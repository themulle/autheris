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
using Autheris.Application.Policy.Classification;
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
    private readonly IProtectionSnapshotProvider? _protectionProvider;
    private readonly ITableMetadataRepository? _tableMetadataRepository;
    private readonly IHitLStepUpTicketContext? _ticketContext;
    private readonly IAuditWriter? _auditWriter;
    private readonly ILogger<HitLStepUpEnforcer>? _logger;
    private readonly EffectiveColumnClassificationReader? _classificationReader;
    private int _providerWarned;

    public HitLStepUpEnforcer(
        IOptions<GatewayOptions>? options = null,
        IHitLStepUpApprovalService? approvalService = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        ITableMetadataRepository? tableMetadataRepository = null,
        IHitLStepUpTicketContext? ticketContext = null,
        IAuditWriter? auditWriter = null,
        ILogger<HitLStepUpEnforcer>? logger = null,
        EffectiveColumnClassificationReader? classificationReader = null)
    {
        _classificationReader = classificationReader;
        _options = options ?? Options.Create(new GatewayOptions());
        _approvalService = approvalService;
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
            var effective = await _protectionProvider.GetAsync(table, ct).ConfigureAwait(false);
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
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> effectiveClassifications;
        if (decision?.ColumnPolicy is { } resolved)
        {
            effectiveClassifications = resolved.Classifications;
        }
        else
        {
            try
            {
                effectiveClassifications = _classificationReader is null
                    ? EffectiveColumnClassifications.Merge(metadata, null)
                    : await _classificationReader.ReadAsync(metadata, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                // The classifications that decide the step-up cannot be read: the table needs the ticket (fail closed).
                _logger?.LogError("HitL step-up could not read the column classifications ({ExceptionType}); the table is treated as step-up restricted.", ex.GetType().Name);
                return true;
            }
        }

        foreach (var classifications in effectiveClassifications.Values)
        {
            var effectiveList = ClassificationMetadata.DeduplicateScoped(classifications);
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

    public async ValueTask<bool> AppliesAsync(
        HitLStepUpTableTarget target,
        ClaimsPrincipal? principal,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (!_options.Value.HitLStepUp.Enabled)
        {
            return false;
        }
        return await IsTableStepUpRestrictedAsync(target.Table, target.Decision, target.Metadata, ct).ConfigureAwait(false);
    }

    public async ValueTask<HitLStepUpOutcome> EnforceAsync(HitLStepUpRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!_options.Value.HitLStepUp.Enabled || request.Tables.Count == 0)
        {
            return HitLStepUpOutcome.Allow;
        }

        // Step-up applies to every caller on every channel: no token scope exempts a caller from it.
        var deferConsumption = !request.ConsumeTickets;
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

            if (await IsTableStepUpRestrictedAsync(entry.Table, entry.Decision, entry.Metadata, ct).ConfigureAwait(false))
            {
                restrictedTables.Add(entry.Table);
            }
        }

        if (restrictedTables.Count == 0)
        {
            return HitLStepUpOutcome.Allow;
        }

        restrictedTables.Sort(static (left, right) => string.Compare(left.ToQualifiedName(), right.ToQualifiedName(), StringComparison.OrdinalIgnoreCase));

        if (request.ReplaceScopeBinding && _ticketContext is not null)
        {
            _ticketContext.BindOperation(request.Surface, request.CanonicalPayload ?? request.CanonicalPayloadFactory?.Invoke());
        }

        var effectiveSurface = !string.IsNullOrWhiteSpace(_ticketContext?.OperationSurface)
            ? _ticketContext.OperationSurface!
            : request.Surface;

        if (_approvalService is null)
        {
            await AuditStepUpDenialAsync(requesterSid, restrictedTables[0], effectiveSurface, null, "approval_unavailable", ct).ConfigureAwait(false);
            return Deny(request, restrictedTables[0], "Step-up approval is unavailable.");
        }

        var effectivePayload = _ticketContext?.CanonicalPayload ?? request.CanonicalPayload ?? request.CanonicalPayloadFactory?.Invoke() ?? effectiveSurface;
        var suppliedTicketId = HitLStepUpTicketContext.NormalizeTicketId(request.SuppliedTicketId) ?? _ticketContext?.SuppliedTicketId;

        IDisposable? gate = _ticketContext is null
            ? null
            : await _ticketContext.EnterAsync(ct).ConfigureAwait(false);
        try
        {
            return await EnforceRestrictedTablesAsync(
                _approvalService, request, restrictedTables, requesterSid, effectiveSurface, effectivePayload, suppliedTicketId, deferConsumption, ct).ConfigureAwait(false);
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
            // A consumed ticket satisfies exactly the approval it was bound to (surface, table and payload): another read of the
            // same table with a different payload needs its own approval.
            var justification = ComputeJustification(surface, table, payload);
            if (_ticketContext?.IsSatisfiedInScope(requesterSid, justification) == true)
            {
                continue;
            }

            var approved = await approvalService.FindApprovedTicketAsync(surface, requesterSid, table, justification, ct).ConfigureAwait(false);
            var pending = approved is null
                ? await approvalService.FindPendingTicketAsync(surface, requesterSid, table, justification, ct).ConfigureAwait(false)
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
                await AuditStepUpDenialAsync(requesterSid, states[0].Table, surface, suppliedTicketId, "invalid_or_consumed", ct).ConfigureAwait(false);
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
                surface, requesterSid, state.Table, state.Justification, ct).ConfigureAwait(false);
            var stage = state.Pending is not null && string.Equals(state.Pending.ApprovalId, suppliedTicketId, StringComparison.OrdinalIgnoreCase)
                ? "pending"
                : "challenge";
            await AuditStepUpDenialAsync(requesterSid, state.Table, surface, challenge.ApprovalId, stage, ct).ConfigureAwait(false);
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
            // Every table is approved; the statement's execution consumes the tickets (see HitLStepUpRequest.ConsumeTickets).
            return HitLStepUpOutcome.Allow;
        }

        // Phase 2: every table is approved, consume all tickets all-or-nothing.
        var consumeRequests = new HitLTicketConsumeRequest[states.Count];
        for (var i = 0; i < consumeRequests.Length; i++)
        {
            var state = states[i];
            consumeRequests[i] = new HitLTicketConsumeRequest(
                state.Approved!.ApprovalId, surface, requesterSid, state.Table, state.Justification);
        }

        bool consumed;
        try
        {
            consumed = await approvalService.TryConsumeApprovedTicketsAsync(consumeRequests, ct).ConfigureAwait(false);
        }
        catch (HitLStepUpUnavailableException)
        {
            // Single use cannot be guaranteed across replicas right now: nothing was consumed and the request fails closed (503).
            await AuditStepUpDenialAsync(requesterSid, states[0].Table, surface, states[0].Approved!.ApprovalId, "unavailable", ct).ConfigureAwait(false);
            throw;
        }

        if (!consumed)
        {
            await AuditStepUpDenialAsync(requesterSid, states[0].Table, surface, states[0].Approved!.ApprovalId, "invalid_or_consumed", ct).ConfigureAwait(false);
            return Deny(request, states[0].Table, "Step-up approval validation failed.");
        }

        foreach (var state in states)
        {
            _ticketContext?.MarkSatisfiedInScope(requesterSid, state.Justification);
        }

        // The layers this read runs through (a data service that plans a SQL read, say) belong to the same read: they carry the same
        // approval, so the scope is bound to this operation unless an entry point bound it already.
        _ticketContext?.BindOperationIfUnbound(surface, payload);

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

    private async Task AuditStepUpDenialAsync(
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
            var detailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                surface,
                stage,
                ticket_id = ticketId
            });
            await _auditWriter.RecordBestEffortAsync(new AuditLogEntry
            {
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
