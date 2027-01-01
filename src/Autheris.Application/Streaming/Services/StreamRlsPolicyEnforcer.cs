namespace Autheris.Application.Streaming.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Enforcement;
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
public sealed class StreamRlsPolicyEnforcer : IStreamRlsPolicyEnforcer, IQueuedEventPolicyEnforcer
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

        var (refused, decision, metadata) = await AuthorizeAsync(cdcEvent.EventId, cdcEvent.Table, [.. rawPayload.Keys], subscriber, ct).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        var result = Enforce(cdcEvent.EventId, decision!, metadata!, rawPayload);
        if (result.IsAllowed)
        {
            // Webhooks are delivered outside of a request, so an event is counted without a channel.
            _usage.RecordClassReads(Autheris.Domain.Options.DataSources.DataSourceTransportFlags.None, metadata!.Identifier, decision!.Grants);
        }

        return result;
    }

    public async ValueTask<QueuedEventPolicy> ResolveAsync(TableIdentifier table, IReadOnlyCollection<string> columns, ClaimsPrincipal subscriber, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(columns);
        ArgumentNullException.ThrowIfNull(subscriber);
        var (refused, decision, metadata) = await AuthorizeAsync("queued", table, [.. columns], subscriber, ct).ConfigureAwait(false);
        return new QueuedEventPolicy((stamp, payload) => refused ?? EnforceStored(decision!, metadata!, stamp, payload));
    }

    /// <summary>
    /// A payload that was stored under an earlier decision. Under the same policy it is what a new evaluation gives. Under another one the current
    /// levels and masks apply to the stored values (<see cref="MaskStored"/>), and a row rule on a value that is not stored in clear cannot be
    /// answered: the event is refused.
    /// </summary>
    private StreamSecurityDecision EnforceStored(TableAccessDecision decision, TableMetadata metadata, string? stamp, IReadOnlyDictionary<string, object?> payload)
    {
        var (digest, masks) = ReadStamp(stamp);
        if (digest is not null && masks is not null && Autheris.Application.Policy.AccessDecisionDigest.Matches(digest, decision, LevelsOf(decision, metadata))
            && masks.All(m => string.Equals(m.Value, NameOfMask(digest, decision, metadata, m.Key), StringComparison.Ordinal)))
        {
            return StreamSecurityDecision.Allowed(payload) with { PolicyStamp = stamp };
        }

        var policy = EffectiveTablePolicy.Of(decision, metadata);
        IReadOnlyList<string> masked = masks is null
            ? [.. metadata.Columns.Select(static c => c.ColumnName).Where(c => policy.Level(c) != ColumnAccessLevel.Clear)]
            : [.. masks.Keys];
        if (!policy.CanDecideRowsWithout(masked))
        {
            return StreamSecurityDecision.Denied("The current row policy reads a column that the queued event holds masked");
        }

        string? undecided = null;
        var result = Enforce("queued", decision, metadata, payload, (column, value) =>
        {
            var (shown, known) = MaskStored(decision, metadata, column, value, digest, masks);
            undecided ??= known ? null : column;
            return shown;
        });
        if (!result.IsAllowed || undecided is null)
        {
            return result;
        }

        _logger.LogWarning(
            "A queued change event of table '{Table}' is dropped: it does not say whether the stored value of the masked column '{Column}' is masked already.",
            decision.Table.ToQualifiedName(), undecided);
        return StreamSecurityDecision.MaskUnknown("The queued event does not say whether a value is masked already");
    }

    /// <summary>
    /// The value of a masked column of a stored payload. A mask is never applied to its own result: a value that was stored with the mask of now
    /// stays, and one that was stored with another mask is redacted. A payload without a stamp does not say what was masked; its value stays when
    /// the mask changes nothing or the value has the form of the pseudonym. A mask that shows a constant needs to know nothing.
    /// </summary>
    /// <returns>Known is false when nothing tells whether the value is masked already.</returns>
    private (object? Shown, bool Known) MaskStored(
        TableAccessDecision decision, TableMetadata metadata, string column, object value, string? digest, Dictionary<string, string>? masks)
    {
        var fresh = Mask(decision, metadata, column, value);
        if (InMemoryColumnMask.IsConstant(decision, metadata, column, DefaultRedactRule))
        {
            return (fresh, true);
        }

        if (masks is not null)
        {
            return !masks.TryGetValue(column, out var then) ? (fresh, true)
                : string.Equals(then, NameOfMask(digest!, decision, metadata, column), StringComparison.Ordinal) ? (value, true)
                : (_maskingProvider.MaskValue(column, value, DefaultRedactRule), true);
        }

        return fresh is not null && string.Equals(MaskingInputCanonicalizer.ToCanonicalString(fresh), MaskingInputCanonicalizer.ToCanonicalString(value), StringComparison.Ordinal)
            || InMemoryColumnMask.HasFormOfPseudonym(decision, metadata, column, value, fresh) ? (value, true)
            : (null, false);
    }

    // SEC D-3: HMAC pseudonyms use the rule's key id, else the configured default key.
    private object? Mask(TableAccessDecision decision, TableMetadata metadata, string column, object value) => InMemoryColumnMask.Apply(
        decision, metadata, column, value, _maskingProvider, _options.DataMasking?.HmacKeyId, DefaultRedactRule);

    private async ValueTask<(StreamSecurityDecision? Refused, TableAccessDecision? Decision, TableMetadata? Metadata)> AuthorizeAsync(
        string eventId, TableIdentifier table, IReadOnlyList<string> columns, ClaimsPrincipal subscriber, CancellationToken ct)
    {
        // 2. User Identity Extraction (no anonymous fallback: a subscriber without a SID gets nothing)
        var userSidNullable = subscriber.GetUserSid();
        if (userSidNullable == null)
        {
            return (StreamSecurityDecision.IdentityDenied("Access denied: no subject identifier"), null, null);
        }

        var userSid = userSidNullable.Value;

        // 143 (-13): the subscriber's token scopes (claims overload) decide whether a restricted scope is held. The scope
        // set belongs to the token captured at subscribe time and must not outlive it: once the token has expired, nothing is delivered
        // (the subscriber re-subscribes with a fresh token).
        var scopes = TokenAccessScope.GetScopeSet(subscriber.Claims);
        if (scopes.Count > 0 && IsTokenExpired(subscriber))
        {
            _logger.LogDebug("Streaming event '{EventId}' dropped: the subscriber token (scopes) has expired", eventId);
            return (StreamSecurityDecision.IdentityDenied("Token expired"), null, null);
        }

        // 3. Catalog metadata is mandatory (dialect, column list, masking rules) -> fail-closed
        TableMetadata? metadata;
        try
        {
            metadata = await _metadataRepository.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
            if (metadata == null || !metadata.Table.IsActive)
            {
                _logger.LogDebug("Streaming event '{EventId}' dropped: table '{Table}' not found in catalog or inactive", eventId, table.ToQualifiedName());
                return (StreamSecurityDecision.Denied("Table not found in catalog or inactive"), null, null);
            }

            var logicalSource = Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(metadata);
            try
            {
                await _transportGate.EnsureCatalogSourceAsync(logicalSource, ct).ConfigureAwait(false);
            }
            catch (Autheris.Domain.Exceptions.TransportNotAllowedException)
            {
                _logger.LogDebug("Streaming event '{EventId}' dropped: transport not allowed for source '{Source}'", eventId, logicalSource);
                return (StreamSecurityDecision.TransportDenied(), null, null);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to resolve the table of streaming event '{EventId}' - failing closed", eventId);
            return (StreamSecurityDecision.Unavailable("Policy evaluation error"), null, null);
        }

        // The source itself decides rows and columns of a delegated table for its caller; an event does not pass there, so it is not delivered.
        if (metadata.IsDelegatedSource)
        {
            _logger.LogDebug("Streaming event '{EventId}' dropped: table '{Table}' leaves its row rules to the source", eventId, table.ToQualifiedName());
            return (StreamSecurityDecision.NotEnforceable("Row rules of a delegated source cannot be enforced on change events"), null, null);
        }

        // 4. The decision point: one Streaming read decision per event and table. Its caches are keyed by subject context and policy epoch and
        // never outlive a grant. The subscription holds one principal for its whole life: a copy per event keeps values that the decision
        // memorizes per request (caller attributes) from living as long as the subscription.
        var subject = SecurityPrincipalContext.FromPrincipal(new ClaimsPrincipal(subscriber.Identities), clientIp: ResolveClientIp(subscriber), timeProvider: _time);
        if (subject.GroupsExpireAt is { } groupsExpireAt && groupsExpireAt <= _time.GetUtcNow())
        {
            _logger.LogDebug("Streaming event '{EventId}' dropped: subscriber group resolution expired", eventId);
            return (StreamSecurityDecision.IdentityDenied("Principal group claims expired"), null, null);
        }

        TableAccessDecision decision;
        try
        {
            decision = await _decisionPoint.DecideAsync(
                new Autheris.Application.Policy.Pdp.AccessRequest(
                    subject, metadata, Autheris.Application.Policy.Pdp.AccessOperation.Read, Autheris.Application.Policy.Pdp.AccessTransport.Streaming,
                    Columns: columns),
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogError(ex, "Failed to evaluate the streaming access decision for event '{EventId}' - failing closed", eventId);
            return (StreamSecurityDecision.Unavailable("Policy evaluation error"), null, null);
        }

        if (decision is not { IsAllowed: true })
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' on table '{Table}' denied for subscriber '{UserSid}' by the decision point",
                eventId, table.ToQualifiedName(), userSid.Value);
            if (decision is null or { IsTransientFailure: true })
            {
                return (StreamSecurityDecision.Unavailable("Access denied by access policy"), null, null);
            }

            return (StreamSecurityDecision.Denied(
                decision?.DenialKind is TableAccessDenialKind.ConsentMissing or TableAccessDenialKind.ConsentDeny ? "Access denied by consent policy" : "Access denied by access policy"), null, null);
        }

        // A change event cannot evaluate the key source of a virtual filter, so an applying filter drops the event (fail closed).
        if (decision.HasMandatoryRowPolicy || decision.AppliedVirtualFilters is { Count: > 0 })
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' on table '{Table}' dropped for subscriber '{UserSid}': virtual filters apply.",
                eventId, table.ToQualifiedName(), userSid.Value);
            return (StreamSecurityDecision.NotEnforceable("Virtual filters cannot be enforced on change events"), null, null);
        }

        // A row rule on attributes of the caller holds for the token they came from.
        if (decision.CallerAttributes is { Count: > 0 } && IsTokenExpired(subscriber))
        {
            return (StreamSecurityDecision.IdentityDenied("Token expired"), null, null);
        }

        return (null, decision, metadata);
    }

    private StreamSecurityDecision Enforce(string eventId, TableAccessDecision decision, TableMetadata metadata, IReadOnlyDictionary<string, object?> rawPayload, Func<string, object, object?>? maskStored = null)
    {
        // 5. Row policy (fail closed, SQL three-valued logic). Like the SQL path, a decision on a SQL source (and every decision with a policy per
        // cell) must be typed as a whole: a filter that exists as text only would be missed.
        var policy = EffectiveTablePolicy.Of(decision, metadata);
        var mustBeTyped = metadata.DataSourceType == DataSourceType.Sql || decision.PerCellColumns is not null;
        if (!policy.RowsCanBeFiltered || (mustBeTyped && !decision.RequireTypedRowPolicy().IsAllowed))
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' on table '{Table}' dropped: the row policy cannot be evaluated on a change event.",
                eventId, decision.Table.ToQualifiedName());
            return StreamSecurityDecision.NotEnforceable("The row policy cannot be enforced on change events");
        }

        var rowScopes = policy.ScopesOf(rawPayload);
        if (!policy.Admits(rawPayload) || rowScopes is { Count: 0 })
        {
            _logger.LogDebug("Streaming event '{EventId}' filtered out by the row policy", eventId);
            return StreamSecurityDecision.Denied("Filtered by row-level security");
        }

        // 6. Column masking and redaction (level of the decision + catalog sensitivity)
        var maskedResult = new Dictionary<string, object?>(rawPayload.Count, StringComparer.OrdinalIgnoreCase);
        var maskedColumns = new List<string>();
        bool maskingDisabled = decision.MaskingDisabled;

        foreach (var (columnName, rawValue) in rawPayload)
        {
            var catalogColumn = metadata.GetColumn(columnName);
            if (catalogColumn == null)
            {
                // Zero-Trust: columns unknown to the catalog are never streamed (mirrors the query path, which only projects catalog columns)
                continue;
            }

            switch (policy.Level(catalogColumn.ColumnName, rowScopes))
            {
                case ColumnAccessLevel.Deny:
                    // Completely strip column from streaming payload (zero leakage)
                    continue;

                case ColumnAccessLevel.Clear:
                    maskedResult[columnName] = rawValue;
                    break;

                default:
                    if (maskingDisabled)
                    {
                        maskedResult[columnName] = rawValue; // in clear, so the stamp does not name it
                        break;
                    }

                    maskedColumns.Add(catalogColumn.ColumnName);
                    maskedResult[columnName] = rawValue is null ? null
                        : maskStored is null ? Mask(decision, metadata, catalogColumn.ColumnName, rawValue)
                        : maskStored(catalogColumn.ColumnName, rawValue);
                    break;
            }
        }

        return StreamSecurityDecision.Allowed(maskedResult) with { PolicyStamp = StampOf(decision, metadata, maskedColumns) };
    }

    /// <summary>The digest of the decision, and every masked column with the name of its mask, as one word that needs no escaping in JSON.</summary>
    private string StampOf(TableAccessDecision decision, TableMetadata metadata, IEnumerable<string> maskedColumns)
    {
        var digest = Autheris.Application.Policy.AccessDecisionDigest.Create(decision, LevelsOf(decision, metadata));
        return Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(
            string.Join('\n', [digest, .. maskedColumns.Select(c => $"{NameOfMask(digest, decision, metadata, c)}\t{c}")])));
    }

    /// <summary>The digest and the masks by column; no masks for a payload without a stamp.</summary>
    private static (string? Digest, Dictionary<string, string>? Masks) ReadStamp(string? stamp)
    {
        var bytes = new byte[stamp?.Length ?? 0];
        if (stamp is not { Length: > 0 } || !Convert.TryFromBase64String(stamp, bytes, out var length)
            || System.Text.Encoding.UTF8.GetString(bytes, 0, length).Split('\n') is not [var digest, .. var lines])
        {
            return (null, null);
        }

        var masks = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines)
        {
            if (line.Split('\t', 2) is not [var mask, var column])
            {
                return (null, null);
            }

            masks[column] = mask;
        }

        return (digest, masks);
    }

    private string? NameOfMask(string digest, TableAccessDecision decision, TableMetadata metadata, string column)
    {
        var rule = InMemoryColumnMask.EffectiveRule(decision, metadata, column, _options.DataMasking?.HmacKeyId, DefaultRedactRule);
        return Autheris.Application.Policy.AccessDecisionDigest.NameOfMask(
            digest, decision.ColumnMasks, column, System.Text.Json.JsonSerializer.Serialize(rule with { Id = Guid.Empty, TableColumnId = Guid.Empty }));
    }

    private static string LevelsOf(TableAccessDecision decision, TableMetadata metadata) => string.Join('\n', metadata.Columns
        .Select(c => $"{c.ColumnName.ToUpperInvariant()}={(int)decision.GetEffectiveColumnAccess(c.ColumnName, metadata)}").Order(StringComparer.Ordinal))
        + (decision.MaskingDisabled ? "\nmasks off" : string.Empty);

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
