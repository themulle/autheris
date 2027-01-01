namespace Autheris.Application.Streaming.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Enforces the gateway access model on CDC streaming events. The access decision point is the only source of the decision: the enforcer
/// resolves no consents, evaluates no virtual filters and neither reads nor writes the shared decision cache. It applies the one decision to
/// the event payload: row policy, column levels per row, masks.
/// </summary>
public sealed class StreamRlsPolicyEnforcer : IStreamRlsPolicyEnforcer
{
    private static readonly MaskingRule DefaultRedactRule = new() { RuleType = "REDACT", Replacement = "[REDACTED]" };

    private readonly Autheris.Application.Policy.Pdp.IAccessDecisionPoint _decisionPoint;
    private readonly ITableMetadataRepository _metadataRepository;
    private readonly IColumnMaskingProvider _maskingProvider;
    private readonly ILogger<StreamRlsPolicyEnforcer> _logger;
    private readonly IClientIpResolver _clientIpResolver;
    private readonly GatewayOptions _options;
    private readonly TimeProvider _time;
    private readonly Autheris.Application.DataSources.IDataSourceTransportGate _transportGate;
    private readonly Autheris.Application.Usage.IUsageAggregator _usage;

    [ActivatorUtilitiesConstructor]
    public StreamRlsPolicyEnforcer(
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint decisionPoint,
        ITableMetadataRepository metadataRepository,
        IColumnMaskingProvider maskingProvider,
        ILogger<StreamRlsPolicyEnforcer> logger,
        IClientIpResolver clientIpResolver,
        IOptions<GatewayOptions> options,
        TimeProvider time,
        Autheris.Application.DataSources.IDataSourceTransportGate transportGate,
        Autheris.Application.Usage.IUsageAggregator usage)
    {
        ArgumentNullException.ThrowIfNull(decisionPoint);
        ArgumentNullException.ThrowIfNull(metadataRepository);
        ArgumentNullException.ThrowIfNull(maskingProvider);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(clientIpResolver);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Value, nameof(options));
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(transportGate);
        ArgumentNullException.ThrowIfNull(usage);

        _decisionPoint = decisionPoint;
        _metadataRepository = metadataRepository;
        _maskingProvider = maskingProvider;
        _logger = logger;
        _clientIpResolver = clientIpResolver;
        _options = options.Value;
        _time = time;
        _transportGate = transportGate;
        _usage = usage;
    }

    public async ValueTask<StreamSecurityDecision> EvaluateAndMaskAsync(
        CdcEvent cdcEvent,
        ClaimsPrincipal subscriber,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(cdcEvent);
        ArgumentNullException.ThrowIfNull(subscriber);

        // 1. Extract Raw Payload based on Operation
        var rawPayload = cdcEvent.Operation == CdcOperation.Delete
            ? (cdcEvent.Before ?? cdcEvent.After)
            : (cdcEvent.After ?? cdcEvent.Before);

        if (rawPayload == null || rawPayload.Count == 0)
        {
            return StreamSecurityDecision.Denied("Empty event payload");
        }

        // 2. User Identity Extraction (no anonymous fallback: a subscriber without a SID gets nothing)
        var userSidNullable = subscriber.GetUserSid();
        if (userSidNullable == null)
        {
            return StreamSecurityDecision.IdentityDenied("Access denied: no subject identifier");
        }

        var userSid = userSidNullable.Value;

        // 143 (-13): the subscriber's token scopes (claims overload) decide whether a restricted scope is held. The scope
        // set belongs to the token captured at subscribe time and must not outlive it: once the token has expired, nothing is delivered
        // (the subscriber re-subscribes with a fresh token).
        var scopes = TokenAccessScope.GetScopeSet(subscriber.Claims);
        if (scopes.Count > 0 && IsTokenExpired(subscriber))
        {
            _logger.LogDebug("Streaming event '{EventId}' dropped: the subscriber token (scopes) has expired", cdcEvent.EventId);
            return StreamSecurityDecision.IdentityDenied("Token expired");
        }

        // 3. Catalog metadata is mandatory (dialect, column list, masking rules) -> fail-closed
        TableMetadata? metadata;
        try
        {
            metadata = await _metadataRepository.GetTableMetadataAsync(cdcEvent.Table, ct).ConfigureAwait(false);
            if (metadata == null || !metadata.Table.IsActive)
            {
                _logger.LogDebug("Streaming event '{EventId}' dropped: table '{Table}' not found in catalog or inactive", cdcEvent.EventId, cdcEvent.Table.ToQualifiedName());
                return StreamSecurityDecision.Denied("Table not found in catalog or inactive");
            }

            var logicalSource = Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(metadata);
            try
            {
                await _transportGate.EnsureCatalogSourceAsync(logicalSource, ct).ConfigureAwait(false);
            }
            catch (Autheris.Domain.Exceptions.TransportNotAllowedException)
            {
                _logger.LogDebug("Streaming event '{EventId}' dropped: transport not allowed for source '{Source}'", cdcEvent.EventId, logicalSource);
                return StreamSecurityDecision.TransportDenied();
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to resolve the table of streaming event '{EventId}' - failing closed", cdcEvent.EventId);
            return StreamSecurityDecision.Denied("Policy evaluation error");
        }

        // The source itself decides rows and columns of a delegated table for its caller; an event does not pass there, so it is not delivered.
        if (metadata.IsDelegatedSource)
        {
            _logger.LogDebug("Streaming event '{EventId}' dropped: table '{Table}' leaves its row rules to the source", cdcEvent.EventId, cdcEvent.Table.ToQualifiedName());
            return StreamSecurityDecision.NotEnforceable("Row rules of a delegated source cannot be enforced on change events");
        }

        // 4. The decision point: one Streaming read decision per event and table. Its caches are keyed by subject context and policy epoch and
        // never outlive a grant. The subscription holds one principal for its whole life: a copy per event keeps values that the decision
        // memorizes per request (caller attributes) from living as long as the subscription.
        var subject = SecurityPrincipalContext.FromPrincipal(new ClaimsPrincipal(subscriber.Identities), clientIp: ResolveClientIp(subscriber), timeProvider: _time);
        if (subject.GroupsExpireAt is { } groupsExpireAt && groupsExpireAt <= _time.GetUtcNow())
        {
            _logger.LogDebug("Streaming event '{EventId}' dropped: subscriber group resolution expired", cdcEvent.EventId);
            return StreamSecurityDecision.IdentityDenied("Principal group claims expired");
        }

        TableAccessDecision decision;
        try
        {
            decision = await _decisionPoint.DecideAsync(
                new Autheris.Application.Policy.Pdp.AccessRequest(
                    subject, metadata, Autheris.Application.Policy.Pdp.AccessOperation.Read, Autheris.Application.Policy.Pdp.AccessTransport.Streaming,
                    Columns: [.. rawPayload.Keys]),
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogError(ex, "Failed to evaluate the streaming access decision for event '{EventId}' - failing closed", cdcEvent.EventId);
            return StreamSecurityDecision.Denied("Policy evaluation error");
        }

        if (decision is not { IsAllowed: true })
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' on table '{Table}' denied for subscriber '{UserSid}' by the decision point",
                cdcEvent.EventId, cdcEvent.Table.ToQualifiedName(), userSid.Value);
            return StreamSecurityDecision.Denied(
                decision?.DenialKind is TableAccessDenialKind.ConsentMissing or TableAccessDenialKind.ConsentDeny ? "Access denied by consent policy" : "Access denied by access policy");
        }

        // A change event cannot evaluate the key source of a virtual filter, so an applying filter drops the event (fail closed).
        if (decision.MandatoryRowPolicy is not null || !string.IsNullOrWhiteSpace(decision.MandatoryRowPredicateSql) || decision.AppliedVirtualFilters is { Count: > 0 })
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' on table '{Table}' dropped for subscriber '{UserSid}': virtual filters apply.",
                cdcEvent.EventId, cdcEvent.Table.ToQualifiedName(), userSid.Value);
            return StreamSecurityDecision.NotEnforceable("Virtual filters cannot be enforced on change events");
        }

        // A row rule on attributes of the caller holds for the token they came from.
        if (decision.CallerAttributes is { Count: > 0 } && IsTokenExpired(subscriber))
        {
            return StreamSecurityDecision.IdentityDenied("Token expired");
        }

        // 5. Row policy (fail closed, SQL three-valued logic)
        if (!IsRowPolicyEnforceable(decision, metadata))
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' on table '{Table}' dropped for subscriber '{UserSid}': the row policy cannot be evaluated on a change event.",
                cdcEvent.EventId, cdcEvent.Table.ToQualifiedName(), userSid.Value);
            return StreamSecurityDecision.NotEnforceable("The row policy cannot be enforced on change events");
        }

        if (!MatchesRowPolicy(decision, rawPayload, metadata, out var matchedPerCellSignatures))
        {
            _logger.LogDebug("Streaming event '{EventId}' filtered out by the row policy for subscriber '{UserSid}'", cdcEvent.EventId, userSid.Value);
            return StreamSecurityDecision.Denied("Filtered by row-level security");
        }

        // 6. Column masking and redaction (level of the decision + catalog sensitivity)
        var maskedResult = new Dictionary<string, object?>(rawPayload.Count, StringComparer.OrdinalIgnoreCase);
        bool maskingDisabled = decision.MaskingDisabled;

        foreach (var (columnName, rawValue) in rawPayload)
        {
            var catalogColumn = metadata.GetColumn(columnName);
            if (catalogColumn == null)
            {
                // Zero-Trust: columns unknown to the catalog are never streamed (mirrors the query path, which only projects catalog columns)
                continue;
            }

            var accessLevel = matchedPerCellSignatures is not null &&
                              decision.PerCellColumns is Autheris.Application.Policy.RowScopes.PerCellColumnPolicy activePerCell
                ? activePerCell.ResolveColumnForSignatures(catalogColumn.ColumnName, matchedPerCellSignatures)
                : decision.GetEffectiveColumnAccess(catalogColumn.ColumnName, metadata);

            switch (accessLevel)
            {
                case ColumnAccessLevel.Deny:
                    // Completely strip column from streaming payload (zero leakage)
                    continue;

                case ColumnAccessLevel.Clear:
                    maskedResult[columnName] = rawValue;
                    break;

                default:
                    // SEC D-3: HMAC pseudonyms use the rule's key id, else the configured default key.
                    maskedResult[columnName] = rawValue is null || maskingDisabled
                        ? rawValue
                        : Autheris.Application.Policy.Enforcement.InMemoryColumnMask.Apply(
                            decision, metadata, catalogColumn.ColumnName, rawValue, _maskingProvider, _options.DataMasking?.HmacKeyId, DefaultRedactRule);
                    break;
            }
        }

        // Webhooks are delivered outside of a request, so an event is counted without a channel.
        _usage.RecordClassReads(Autheris.Domain.Options.DataSources.DataSourceTransportFlags.None, metadata.Identifier, decision.Grants);
        return StreamSecurityDecision.Allowed(maskedResult);
    }

    /// <summary>
    /// True when the whole row policy of the decision can be evaluated on one row. Like the SQL path, a decision on a SQL source (and every
    /// decision with a typed policy or a policy per cell) must be typed as a whole: a filter that exists as text only would be missed.
    /// </summary>
    private static bool IsRowPolicyEnforceable(TableAccessDecision decision, TableMetadata metadata)
    {
        var mustBeTyped = metadata.DataSourceType == DataSourceType.Sql || decision.RowPolicy is not null || decision.PerCellColumns is not null;
        if (mustBeTyped && !decision.RequireTypedRowPolicy().IsAllowed)
        {
            return false;
        }

        return decision.RowPolicy is null
            || (decision.RowPolicy is Autheris.Application.Policy.PolicyPredicateRowPolicy typed
                && PolicyPredicateRowEvaluator.TryFilter([], typed.Predicate, metadata, out _) == RowPredicateOutcome.Enforceable);
    }

    /// <summary>
    /// True when the decision gives the caller the row of the event. For a decision per cell, <paramref name="signatures"/> are the grant
    /// signatures whose scope covers the row. Every part applies: the policy of the table and the scopes per cell.
    /// </summary>
    private static bool MatchesRowPolicy(
        TableAccessDecision decision, IReadOnlyDictionary<string, object?> payload, TableMetadata metadata, out List<int>? signatures)
    {
        signatures = null;
        if (decision.RowPolicy is not null &&
            (decision.RowPolicy is not Autheris.Application.Policy.PolicyPredicateRowPolicy typed || !PolicyPredicateRowEvaluator.Matches(payload, typed.Predicate, metadata)))
        {
            return false;
        }

        if (decision.PerCellColumns is not null)
        {
            if (decision.PerCellColumns is not Autheris.Application.Policy.RowScopes.PerCellColumnPolicy cells || !cells.TryEvaluateNarrowing(payload, metadata))
            {
                return false;
            }

            signatures = [.. Enumerable.Range(0, cells.Signatures.Count).Where(i => cells.TryEvaluateRowForSignature(i, payload, metadata))];
            return signatures.Count > 0;
        }

        // A filter without a typed form (a source that is not SQL): the text decides.
        return decision.RowPolicy is not null || string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql)
            || StreamingRowFilterAstEvaluator.Matches(payload, decision.CombinedRowFilterSql, metadata.Dialect);
    }

    private bool IsTokenExpired(ClaimsPrincipal subscriber)
    {
        var exp = subscriber.FindFirst("exp")?.Value;
        return exp != null && (!long.TryParse(exp, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var expSeconds) ||
                               expSeconds <= _time.GetUtcNow().ToUnixTimeSeconds());
    }

    private IPAddress ResolveClientIp(ClaimsPrincipal subscriber)
    {
        IPAddress? resolved = null;
        try
        {
            resolved = _clientIpResolver.ResolveClientIp();
        }
        catch (InvalidOperationException)
        {
            // No HTTP context available for this (long-lived) subscription
            resolved = null;
        }

        // The HTTP resolver reports Loopback when no HttpContext is available (typical for long-lived subscriptions);
        // that value is not trustworthy as a client address and is therefore treated as unknown.
        if (resolved != null && !IPAddress.IsLoopback(resolved))
        {
            return resolved;
        }

        // SEC (Low): the token "ip" claim is caller-influenced and is not used as a fallback.
        // SEC H-09: Never fall back to Loopback (which may satisfy "internal network" ABAC rules).
        // The client IP of the request security context is non-nullable, so the unroutable IPAddress.None is used as "unknown".
        return IPAddress.None;
    }
}
