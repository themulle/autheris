using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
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
public sealed class HitLStepUpEnforcer : IHitLStepUpEnforcer, IHitLStepUpApplicability
{
    /// <summary>The surface a governed SQL statement is bound to, whatever channel submitted it.</summary>
    public const string SqlSurface = "http:sql";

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
    private int _providerWarned;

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

        if (_protectionProvider is null)
        {
            if (Interlocked.Exchange(ref _providerWarned, 1) == 0)
            {
                _logger?.LogWarning("HitL step-up has no protection snapshot provider; the secret-class check is skipped and only classification metadata drives step-up.");
            }
        }
        else
        {
            TenantId parsedTenant;
            if (string.Equals(tenantId, TenantId.Platform.Value, StringComparison.Ordinal))
            {
                parsedTenant = TenantId.Platform;
            }
            else if (!TenantId.TryParse(tenantId, out parsedTenant))
            {
                // Fail closed: the protection class cannot be resolved for an unparsable tenant.
                return true;
            }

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

    /// <summary>False when the caller is cleared by the restricted-scope gate; a missing principal never clears.</summary>
    private bool PassesRestrictedScopeGate(ClaimsPrincipal? principal, bool requireRestrictedScope) =>
        !(requireRestrictedScope && principal is not null &&
          _restrictedScopePolicy.HeldBy(TokenAccessScope.GetScopeSet(principal.Claims)).Count == 0);

    public async ValueTask<bool> AppliesAsync(
        HitLStepUpTableTarget target,
        ClaimsPrincipal? principal,
        bool requireRestrictedScope,
        string? tenantId,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (!_options.Value.HitLStepUp.Enabled || !PassesRestrictedScopeGate(principal, requireRestrictedScope))
        {
            return false;
        }

        var resolved = !string.IsNullOrWhiteSpace(tenantId) ? tenantId.Trim() : ResolveSafeTenantId(principal);
        return await IsTableStepUpRestrictedAsync(target.Table, target.Decision, target.Metadata, resolved, ct).ConfigureAwait(false);
    }

    public async ValueTask<HitLStepUpOutcome> EnforceAsync(HitLStepUpRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!_options.Value.HitLStepUp.Enabled || request.Tables.Count == 0)
        {
            return HitLStepUpOutcome.Allow;
        }

        // A missing principal is never a bypass: without claims the restricted-scope check cannot clear the caller,
        // so enforcement continues and restricted tables still require an approved ticket.
        if (!PassesRestrictedScopeGate(request.Principal, request.RequireRestrictedScope))
        {
            return HitLStepUpOutcome.Allow;
        }

        var deferConsumption = !request.ConsumeWhenRestrictedScopeHeld && request.Principal is not null &&
            _restrictedScopePolicy.HeldBy(TokenAccessScope.GetScopeSet(request.Principal.Claims)).Count > 0;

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

        if (_approvalService is null)
        {
            await AuditStepUpDenialAsync(tenantId, requesterSid, restrictedTables[0], effectiveSurface, null, "approval_unavailable", ct).ConfigureAwait(false);
            return Deny(request, restrictedTables[0], "Step-up approval is unavailable.");
        }

        var effectivePayload = _ticketContext?.CanonicalPayload ?? request.CanonicalPayload ?? effectiveSurface;
        var suppliedTicketId = HitLStepUpTicketContext.NormalizeTicketId(request.SuppliedTicketId) ?? _ticketContext?.SuppliedTicketId;

        IDisposable? gate = _ticketContext is null
            ? null
            : await _ticketContext.EnterAsync(ct).ConfigureAwait(false);
        try
        {
            return await EnforceRestrictedTablesAsync(
                _approvalService, request, restrictedTables, tenantId, requesterSid, effectiveSurface, effectivePayload, suppliedTicketId, deferConsumption, ct).ConfigureAwait(false);
        }
        finally
        {
            gate?.Dispose();
        }
    }

    [Autheris.Application.Policy.Explain.TracesMechanism(Autheris.Domain.Model.DecisionTraceMechanism.HitLStepUp)]
    private async ValueTask<HitLStepUpOutcome> EnforceRestrictedTablesAsync(
        IHitLStepUpApprovalService approvalService,
        HitLStepUpRequest request,
        List<TableIdentifier> restrictedTables,
        string tenantId,
        string requesterSid,
        string surface,
        string payload,
        string? suppliedTicketId,
        bool deferConsumption,
        CancellationToken ct)
    {
        // Phase 1: read-only lookups. Nothing is consumed until every table is approved.
        var states = new List<TableStepUpState>(restrictedTables.Count);
        foreach (var table in restrictedTables)
        {
            if (_ticketContext?.IsSatisfiedInScope(tenantId, requesterSid, table) == true)
            {
                continue;
            }

            var justification = ComputeJustification(surface, table, payload);
            var approved = await approvalService.FindApprovedTicketAsync(surface, tenantId, requesterSid, table, justification, ct).ConfigureAwait(false);
            var pending = approved is null
                ? await approvalService.FindPendingTicketAsync(surface, tenantId, requesterSid, table, justification, ct).ConfigureAwait(false)
                : null;
            states.Add(new TableStepUpState(table, justification, approved, pending));
        }

        if (states.Count == 0)
        {
            return HitLStepUpOutcome.Allow;
        }

        if (!string.IsNullOrWhiteSpace(suppliedTicketId))
        {
            var known = false;
            foreach (var state in states)
            {
                if (string.Equals(state.Approved?.ApprovalId, suppliedTicketId, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(state.Pending?.ApprovalId, suppliedTicketId, StringComparison.OrdinalIgnoreCase))
                {
                    known = true;
                    break;
                }
            }

            if (!known)
            {
                await AuditStepUpDenialAsync(tenantId, requesterSid, states[0].Table, surface, suppliedTicketId, "invalid_or_consumed", ct).ConfigureAwait(false);
                return Deny(request, states[0].Table, "Step-up approval validation failed.");
            }
        }

        string? firstChallengeId = null;
        TableIdentifier? firstChallengeTable = null;
        foreach (var state in states)
        {
            if (state.Approved is not null)
            {
                continue;
            }

            var challenge = state.Pending ?? await approvalService.CreateChallengeAsync(
                surface, tenantId, requesterSid, state.Table, state.Justification, ct).ConfigureAwait(false);
            var stage = state.Pending is not null && string.Equals(state.Pending.ApprovalId, suppliedTicketId, StringComparison.OrdinalIgnoreCase)
                ? "pending"
                : "challenge";
            await AuditStepUpDenialAsync(tenantId, requesterSid, state.Table, surface, challenge.ApprovalId, stage, ct).ConfigureAwait(false);
            if (firstChallengeId is null)
            {
                firstChallengeId = challenge.ApprovalId;
                firstChallengeTable = state.Table;
            }
        }

        if (firstChallengeId is not null && firstChallengeTable is { } blocked)
        {
            if (request.ThrowOnDeny)
            {
                throw new HitLStepUpRequiredException(firstChallengeId, blocked);
            }

            return new HitLStepUpOutcome(Allowed: false, IsChallenge: true, TicketId: firstChallengeId, BlockedTable: blocked);
        }

        if (deferConsumption)
        {
            // Every table is approved; the statement's execution consumes the tickets (see HitLStepUpRequest.ConsumeWhenRestrictedScopeHeld).
            return HitLStepUpOutcome.Allow;
        }

        // Phase 2: every table is approved, consume all tickets all-or-nothing.
        var consumeRequests = new HitLTicketConsumeRequest[states.Count];
        for (var i = 0; i < consumeRequests.Length; i++)
        {
            var state = states[i];
            consumeRequests[i] = new HitLTicketConsumeRequest(
                state.Approved!.ApprovalId, surface, tenantId, requesterSid, state.Table, state.Justification);
        }

        var consumed = await approvalService.TryConsumeApprovedTicketsAsync(consumeRequests, ct).ConfigureAwait(false);
        if (!consumed)
        {
            await AuditStepUpDenialAsync(tenantId, requesterSid, states[0].Table, surface, states[0].Approved!.ApprovalId, "invalid_or_consumed", ct).ConfigureAwait(false);
            return Deny(request, states[0].Table, "Step-up approval validation failed.");
        }

        foreach (var state in states)
        {
            _ticketContext?.MarkSatisfiedInScope(tenantId, requesterSid, state.Table);
        }

        return HitLStepUpOutcome.Allow;
    }

    private static HitLStepUpOutcome Deny(HitLStepUpRequest request, TableIdentifier table, string message)
    {
        if (request.ThrowOnDeny)
        {
            throw new GatewayForbiddenException(message, "ACCESS_DENIED");
        }

        return new HitLStepUpOutcome(Allowed: false, IsChallenge: false, TicketId: null, BlockedTable: table);
    }

    private sealed record TableStepUpState(
        TableIdentifier Table,
        string Justification,
        HitLApprovalTicket? Approved,
        HitLApprovalTicket? Pending);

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
            Autheris.Domain.Diagnostics.LogSanitizer.Sanitize(table.ToString()),
            Autheris.Domain.Diagnostics.LogSanitizer.Sanitize(surface),
            Autheris.Domain.Diagnostics.LogSanitizer.Sanitize(stage),
            ticketId is null ? "<none>" : Autheris.Domain.Diagnostics.LogSanitizer.Sanitize(ticketId));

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
