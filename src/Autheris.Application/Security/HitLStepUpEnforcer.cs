using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Application.Security;

/// <summary>
/// Unified implementation of Human-in-the-Loop step-up evaluation and ticket binding across MCP and HTTP read paths (#1458).
/// </summary>
public sealed class HitLStepUpEnforcer : IHitLStepUpEnforcer
{
    private static readonly string[] StepUpSensitiveCodes =
    [
        ClassificationScopes.PiiSpecialCode,
        "L4_STRICTLY_CONFIDENTIAL",
        "SECRET",
        "RESTRICTED"
    ];

    private readonly IOptions<GatewayOptions> _options;
    private readonly IHitLStepUpApprovalService? _approvalService;
    private readonly IRestrictedScopePolicy _restrictedScopePolicy;
    private readonly IProtectionSnapshotProvider? _protectionProvider;
    private readonly ITableMetadataRepository? _tableMetadataRepository;
    private readonly IHitLStepUpTicketContext? _ticketContext;
    private readonly IAuditWriter? _auditWriter;
    private readonly ILogger<HitLStepUpEnforcer>? _logger;

    public HitLStepUpEnforcer(
        IOptions<GatewayOptions>? options = null,
        IHitLStepUpApprovalService? approvalService = null,
        IRestrictedScopePolicy? restrictedScopePolicy = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        ITableMetadataRepository? tableMetadataRepository = null,
        IHitLStepUpTicketContext? ticketContext = null,
        IAuditWriter? auditWriter = null,
        ILogger<HitLStepUpEnforcer>? logger = null)
    {
        _options = options ?? Options.Create(new GatewayOptions());
        _approvalService = approvalService;
        _restrictedScopePolicy = restrictedScopePolicy ?? RestrictedScopePolicy.Default;
        _protectionProvider = protectionProvider;
        _tableMetadataRepository = tableMetadataRepository;
        _ticketContext = ticketContext;
        _auditWriter = auditWriter;
        _logger = logger;
    }

    public async ValueTask<bool> IsTableStepUpRestrictedAsync(
        TableIdentifier table,
        TableAccessDecision? decision,
        TableMetadata? metadata,
        string? tenantId,
        CancellationToken ct = default)
    {
        if (decision is not null &&
            decision.Reasons.Any(static r =>
                r.Step == DecisionStep.Protection &&
                string.Equals(r.SourceId, ProtectionClass.Secret.ToCanonicalName(), StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (_protectionProvider is not null && TenantId.TryParse(tenantId, out var parsedTenant))
        {
            var effective = await _protectionProvider.GetAsync(parsedTenant, table, ct).ConfigureAwait(false);
            if (SecretFourEyesRule.MaxEffectiveClass(effective) == ProtectionClass.Secret)
            {
                return true;
            }
        }

        if (metadata is null && _tableMetadataRepository is not null)
        {
            try
            {
                metadata = await _tableMetadataRepository.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
            }
            catch (TableNotFoundException)
            {
                metadata = null;
            }
        }

        if (metadata is null)
        {
            return false;
        }

        var stepUpLevels = BuildStepUpSensitivitySet(_options.Value.Classification);
        foreach (var classifications in metadata.ColumnClassifications.Values)
        {
            var effectiveList = ClassificationMetadata.DeduplicateScoped(classifications, tenantId);
            foreach (var cc in effectiveList)
            {
                if (!string.IsNullOrWhiteSpace(cc.Code) && stepUpLevels.Contains(cc.Code.Trim()))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public async ValueTask<HitLStepUpOutcome> EnforceAsync(HitLStepUpRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!_options.Value.HitLStepUp.Enabled || _approvalService is null || request.Tables.Count == 0)
        {
            return HitLStepUpOutcome.Allow;
        }

        if (request.RequireRestrictedScope)
        {
            if (request.Principal is null)
            {
                return HitLStepUpOutcome.Allow;
            }

            var callerScopes = TokenAccessScope.GetScopeSet(request.Principal.Claims);
            if (_restrictedScopePolicy.HeldBy(callerScopes).Count == 0)
            {
                return HitLStepUpOutcome.Allow;
            }
        }

        var tenantId = !string.IsNullOrWhiteSpace(request.TenantId)
            ? request.TenantId.Trim()
            : ResolveSafeTenantId(request.Principal);
        var requesterSid = !string.IsNullOrWhiteSpace(request.RequesterSid)
            ? request.RequesterSid.Trim()
            : request.Principal?.GetUserSid()?.Value ?? "anonymous";

        var restrictedTables = new List<TableIdentifier>();
        var seenTables = new HashSet<TableIdentifier>();
        foreach (var entry in request.Tables)
        {
            if (!seenTables.Add(entry.Table))
            {
                continue;
            }

            if (await IsTableStepUpRestrictedAsync(entry.Table, entry.Decision, entry.Metadata, tenantId, ct).ConfigureAwait(false))
            {
                restrictedTables.Add(entry.Table);
            }
        }

        if (restrictedTables.Count == 0)
        {
            return HitLStepUpOutcome.Allow;
        }

        restrictedTables.Sort(static (left, right) => string.Compare(left.ToQualifiedName(), right.ToQualifiedName(), StringComparison.OrdinalIgnoreCase));

        var effectiveSurface = !string.IsNullOrWhiteSpace(_ticketContext?.OperationSurface)
            ? _ticketContext.OperationSurface!
            : request.Surface;
        var effectivePayload = _ticketContext?.CanonicalPayload ?? request.CanonicalPayload ?? effectiveSurface;
        var suppliedTicketId = !string.IsNullOrWhiteSpace(request.SuppliedTicketId)
            ? request.SuppliedTicketId.Trim()
            : _ticketContext?.SuppliedTicketId;

        foreach (var restrictedTable in restrictedTables)
        {
            if (_ticketContext?.IsSatisfiedInScope(tenantId, requesterSid, restrictedTable) == true)
            {
                continue;
            }

            var justification = ComputeJustification(effectiveSurface, restrictedTable, effectivePayload);

            if (!string.IsNullOrWhiteSpace(suppliedTicketId))
            {
                var consumed = await _approvalService.TryConsumeApprovedTicketAsync(
                    suppliedTicketId,
                    effectiveSurface,
                    tenantId,
                    requesterSid,
                    restrictedTable,
                    justification,
                    ct).ConfigureAwait(false);
                if (consumed)
                {
                    _ticketContext?.MarkSatisfiedInScope(tenantId, requesterSid, restrictedTable);
                    continue;
                }

                var pending = await _approvalService.FindPendingTicketAsync(
                    effectiveSurface,
                    tenantId,
                    requesterSid,
                    restrictedTable,
                    justification,
                    ct).ConfigureAwait(false);
                if (pending is not null && string.Equals(pending.ApprovalId, suppliedTicketId, StringComparison.OrdinalIgnoreCase))
                {
                    await AuditStepUpDenialAsync(tenantId, requesterSid, restrictedTable, effectiveSurface, pending.ApprovalId, "pending", ct).ConfigureAwait(false);
                    if (request.ThrowOnDeny)
                    {
                        throw new HitLStepUpRequiredException(pending.ApprovalId, restrictedTable);
                    }
                    return new HitLStepUpOutcome(Allowed: false, IsChallenge: true, TicketId: pending.ApprovalId, BlockedTable: restrictedTable);
                }

                await AuditStepUpDenialAsync(tenantId, requesterSid, restrictedTable, effectiveSurface, suppliedTicketId, "invalid_or_consumed", ct).ConfigureAwait(false);
                if (request.ThrowOnDeny)
                {
                    throw new GatewayForbiddenException("Step-up approval validation failed.", "ACCESS_DENIED");
                }
                return new HitLStepUpOutcome(Allowed: false, IsChallenge: false, TicketId: null, BlockedTable: restrictedTable);
            }

            var approved = await _approvalService.FindApprovedTicketAsync(
                effectiveSurface,
                tenantId,
                requesterSid,
                restrictedTable,
                justification,
                ct).ConfigureAwait(false);
            if (approved is not null)
            {
                var consumed = await _approvalService.TryConsumeApprovedTicketAsync(
                    approved.ApprovalId,
                    effectiveSurface,
                    tenantId,
                    requesterSid,
                    restrictedTable,
                    justification,
                    ct).ConfigureAwait(false);
                if (consumed)
                {
                    _ticketContext?.MarkSatisfiedInScope(tenantId, requesterSid, restrictedTable);
                    continue;
                }
            }

            var existingPending = await _approvalService.FindPendingTicketAsync(
                effectiveSurface,
                tenantId,
                requesterSid,
                restrictedTable,
                justification,
                ct).ConfigureAwait(false);
            var challenge = existingPending ?? await _approvalService.CreateChallengeAsync(
                effectiveSurface,
                tenantId,
                requesterSid,
                restrictedTable,
                justification,
                ct).ConfigureAwait(false);

            await AuditStepUpDenialAsync(tenantId, requesterSid, restrictedTable, effectiveSurface, challenge.ApprovalId, "challenge", ct).ConfigureAwait(false);
            if (request.ThrowOnDeny)
            {
                throw new HitLStepUpRequiredException(challenge.ApprovalId, restrictedTable);
            }
            return new HitLStepUpOutcome(Allowed: false, IsChallenge: true, TicketId: challenge.ApprovalId, BlockedTable: restrictedTable);
        }

        return HitLStepUpOutcome.Allow;
    }

    public static string ComputeJustification(string surface, TableIdentifier targetTable, string? canonicalPayload)
    {
        var normalizedSurface = (surface ?? string.Empty).Trim().ToLowerInvariant();
        var payloadText = string.IsNullOrWhiteSpace(canonicalPayload) ? "{}" : canonicalPayload.Trim();
        var raw = $"{normalizedSurface}|{targetTable}|{payloadText}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return $"stepup:v1:{Convert.ToHexString(hash).ToLowerInvariant()}";
    }

    private static HashSet<string> BuildStepUpSensitivitySet(ClassificationOptions? classification)
    {
        var set = new HashSet<string>(StepUpSensitiveCodes, StringComparer.OrdinalIgnoreCase);
        if (classification is null)
        {
            return set;
        }

        foreach (var level in classification.SensitivityLevels)
        {
            if (level.RequiresStepUpAuth || level.ProtectionClass.NormalizeOrConfidential() == ProtectionClass.Secret)
            {
                set.Add(level.Key);
            }
        }

        foreach (var (levelKey, protectionClass) in classification.LevelProtectionClasses)
        {
            if (protectionClass.NormalizeOrConfidential() == ProtectionClass.Secret)
            {
                set.Add(levelKey);
            }
        }

        return set;
    }

    private static string ResolveSafeTenantId(System.Security.Claims.ClaimsPrincipal? principal)
    {
        if (principal is null)
        {
            return TenantId.Platform.Value!;
        }

        var read = Autheris.Domain.Tenancy.TenantClaimReader.Read(principal);
        return read.Kind == Autheris.Domain.Tenancy.ClaimTenantKind.Valid && !string.IsNullOrWhiteSpace(read.Tenant.Value)
            ? read.Tenant.Value!
            : TenantId.Platform.Value!;
    }

    private async Task AuditStepUpDenialAsync(
        string tenantId,
        string requesterSid,
        TableIdentifier table,
        string surface,
        string? ticketId,
        string stage,
        CancellationToken ct)
    {
        _logger?.LogInformation(
            "HitL step-up gate blocked read on restricted table '{Table}' over '{Surface}' (Stage={Stage}, TicketId={TicketId}).",
            table,
            surface,
            stage,
            ticketId ?? "<none>");

        if (_auditWriter is null)
        {
            return;
        }

        try
        {
            var parsedTenant = TenantId.TryParse(tenantId, out var t) ? t : TenantId.Platform;
            var detailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                surface,
                stage,
                ticket_id = ticketId
            });
            await _auditWriter.RecordBestEffortAsync(new AuditLogEntry
            {
                TenantId = parsedTenant,
                EventType = AuditEventTypes.StepUpApprovalAttempted,
                ActorSid = new Sid(requesterSid),
                TargetTable = table.ToString(),
                Decision = "DENY",
                TraceId = Autheris.Application.Common.TraceContextResolver.GetCurrentTraceId(),
                DetailsJson = detailsJson
            }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger?.LogWarning("Failed to write HitL step-up denial audit entry ({ExceptionType}).", ex.GetType().Name);
        }
    }
}
