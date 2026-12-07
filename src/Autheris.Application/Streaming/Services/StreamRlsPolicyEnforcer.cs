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
/// Enforces the gateway access model on CDC streaming events.
/// SEC H-09: Uses the same decision chain as <see cref="GatewayExecutionService"/>:
/// consent (via <see cref="IConsentResolutionService"/> and the consent cache) -> the access decision point as additional gate
/// -> catalog masking (sensitive columns / ColumnMaskingRules are masked unless explicitly released as Clear).
/// </summary>
public sealed class StreamRlsPolicyEnforcer : IStreamRlsPolicyEnforcer
{
    private static readonly MaskingRule DefaultRedactRule = new() { RuleType = "REDACT", Replacement = "[REDACTED]" };

    private readonly Autheris.Application.Policy.Pdp.IAccessDecisionPoint _decisionPoint;
    private readonly IIndividualGrantLimits _grantLimits;
    private readonly ITableMetadataRepository _metadataRepository;
    private readonly IColumnMaskingProvider _maskingProvider;
    private readonly IEpochValidationService _epochValidationService;
    private readonly ILogger<StreamRlsPolicyEnforcer> _logger;
    private readonly IConsentRepository _consentRepository;
    private readonly IConsentResolutionService _resolutionService;
    private readonly IConsentCacheService _cacheService;
    private readonly IClientIpResolver _clientIpResolver;
    private readonly GatewayOptions _options;
    private readonly Autheris.Application.DataSources.IDataSourceTransportGate _transportGate;

    private readonly Autheris.Application.VirtualFilters.IMandatoryRowFilterResolver _mandatoryFilters;
    private readonly Autheris.Application.Identity.Attributes.ICallerAttributeResolver _callerAttributes;
    private readonly TimeProvider _time;

    [ActivatorUtilitiesConstructor]
    public StreamRlsPolicyEnforcer(
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint decisionPoint,
        ITableMetadataRepository metadataRepository,
        IColumnMaskingProvider maskingProvider,
        IEpochValidationService epochValidationService,
        ILogger<StreamRlsPolicyEnforcer> logger,
        IConsentRepository consentRepository,
        IConsentResolutionService resolutionService,
        IConsentCacheService cacheService,
        IClientIpResolver clientIpResolver,
        IOptions<GatewayOptions> options,
        Autheris.Application.VirtualFilters.IMandatoryRowFilterResolver mandatoryFilters,
        Autheris.Application.Identity.Attributes.ICallerAttributeResolver callerAttributes,
        TimeProvider time,
        Autheris.Application.DataSources.IDataSourceTransportGate transportGate,
        IIndividualGrantLimits individualGrantLimits)
    {
        ArgumentNullException.ThrowIfNull(individualGrantLimits);
        _grantLimits = individualGrantLimits;
        ArgumentNullException.ThrowIfNull(decisionPoint);
        ArgumentNullException.ThrowIfNull(metadataRepository);
        ArgumentNullException.ThrowIfNull(maskingProvider);
        ArgumentNullException.ThrowIfNull(epochValidationService);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(consentRepository);
        ArgumentNullException.ThrowIfNull(resolutionService);
        ArgumentNullException.ThrowIfNull(cacheService);
        ArgumentNullException.ThrowIfNull(clientIpResolver);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Value, nameof(options));
        ArgumentNullException.ThrowIfNull(mandatoryFilters);
        ArgumentNullException.ThrowIfNull(callerAttributes);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(transportGate);

        _decisionPoint = decisionPoint;
        _metadataRepository = metadataRepository;
        _maskingProvider = maskingProvider;
        _epochValidationService = epochValidationService;
        _logger = logger;
        _consentRepository = consentRepository;
        _resolutionService = resolutionService;
        _cacheService = cacheService;
        _clientIpResolver = clientIpResolver;
        _options = options.Value;
        _mandatoryFilters = mandatoryFilters;
        _callerAttributes = callerAttributes;
        _time = time;
        _transportGate = transportGate;
    }

    public async ValueTask<StreamSecurityDecision> EvaluateAndMaskAsync(
        CdcEvent cdcEvent,
        ClaimsPrincipal subscriber,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(cdcEvent);
        ArgumentNullException.ThrowIfNull(subscriber);

        // 1. Tenant Isolation Check (INF-08: tenant taken strictly from realm-bound GetTenantId())
        TenantId tenantId;
        try
        {
            tenantId = subscriber.GetTenantId();
        }
        catch
        {
            return StreamSecurityDecision.Denied("Tenant mismatch");
        }

        var rawTenantClaim = subscriber.Claims.FirstOrDefault(c =>
            string.Equals(c.Type, "tenant_id", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(c.Type, "tenant", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(c.Type, "tid", StringComparison.OrdinalIgnoreCase))?.Value;

        if (rawTenantClaim != null && !string.Equals(rawTenantClaim, tenantId.Value, StringComparison.OrdinalIgnoreCase))
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' dropped due to conflicting raw tenant claim (Raw: {RawTenant}, Bound: {BoundTenant})",
                cdcEvent.EventId, rawTenantClaim, tenantId.Value);
            return StreamSecurityDecision.Denied("Tenant mismatch");
        }

        if (string.IsNullOrWhiteSpace(cdcEvent.TenantId) ||
            !string.Equals(cdcEvent.TenantId, tenantId.Value, StringComparison.OrdinalIgnoreCase))
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' dropped due to tenant mismatch (Event: {EventTenant}, Subscriber: {SubTenant})",
                cdcEvent.EventId, cdcEvent.TenantId, tenantId.Value);
            return StreamSecurityDecision.Denied("Tenant mismatch");
        }

        // 2. Extract Raw Payload based on Operation
        var rawPayload = cdcEvent.Operation == CdcOperation.Delete
            ? (cdcEvent.Before ?? cdcEvent.After)
            : (cdcEvent.After ?? cdcEvent.Before);

        if (rawPayload == null || rawPayload.Count == 0)
        {
            return StreamSecurityDecision.Denied("Empty event payload");
        }

        // 3. User Identity Extraction (no anonymous fallback: a subscriber without a SID gets nothing)
        var userSidNullable = subscriber.GetUserSid();
        if (userSidNullable == null)
        {
            return StreamSecurityDecision.Denied("Access denied: no subject identifier");
        }

        var userSid = userSidNullable.Value;
        var groupSids = subscriber.GetGroupSids();
        var roles = subscriber.GetUserRoles();

        // 143 (-13): the subscriber's token scopes (claims overload) decide whether a restricted scope is held. The scope
        // set belongs to the token captured at subscribe time and must not outlive it: once the token has expired, nothing is delivered
        // (the subscriber re-subscribes with a fresh token).
        var scopes = TokenAccessScope.GetScopeSet(subscriber.Claims);
        if (scopes.Count > 0 && IsTokenExpired(subscriber))
        {
            _logger.LogDebug("Streaming event '{EventId}' dropped: the subscriber token (scopes) has expired", cdcEvent.EventId);
            return StreamSecurityDecision.Denied("Token expired");
        }

        // 4. Catalog metadata is mandatory (dialect, column list, masking rules) -> fail-closed
        TableMetadata? metadata;
        TableAccessDecision decision;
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

            // 5. Consent decision (same chain as GatewayExecutionService)
            decision = await ResolveConsentDecisionAsync(tenantId, userSid, groupSids, roles, scopes, cdcEvent.Table, metadata, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to evaluate streaming consent decision for event '{EventId}' - failing closed", cdcEvent.EventId);
            return StreamSecurityDecision.Denied("Policy evaluation error");
        }

        if (metadata == null)
        {
            return StreamSecurityDecision.Denied("Table not found in catalog");
        }

        if (decision.DenialKind == TableAccessDenialKind.ConsentDeny)
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' on table '{Table}' denied for subscriber '{UserSid}' by explicit deny consent policy",
                cdcEvent.EventId, cdcEvent.Table.ToQualifiedName(), userSid.Value);
            return StreamSecurityDecision.Denied("Access denied by consent policy");
        }

        if (decision.IsAllowed)
        {
            // Virtual filters: a change event cannot evaluate the filter's subquery, so an applying filter drops the event
            // (fail closed), like an uncovered object.
            var mandatory = await _mandatoryFilters.ResolveAsync(
                new Autheris.Application.VirtualFilters.MandatoryFilterQuery(userSid, groupSids, roles, tenantId, metadata), ct).ConfigureAwait(false);
            if (mandatory.IsDenied || mandatory.PredicateSql != null)
            {
                _logger.LogDebug(
                    "Streaming event '{EventId}' on table '{Table}' dropped for subscriber '{UserSid}': virtual filters apply.",
                    cdcEvent.EventId, cdcEvent.Table.ToQualifiedName(), userSid.Value);
                return StreamSecurityDecision.Denied("Virtual filters cannot be enforced on change events");
            }
        }

        // 6. The decision point: one Streaming read decision per event table as an additional gate and baseline evaluator. Its consent
        // cache is keyed by tenant, subject context and policy epoch and never outlives a grant. A deny, expired groups, a failure or a mandatory predicate
        // (an event cannot evaluate a subquery) drops the event (fail closed).
        var subject = Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(subscriber, tenantId, clientIp: ResolveClientIp(subscriber));
        if (subject.GroupsExpireAt is { } groupsExpireAt && groupsExpireAt <= _time.GetUtcNow())
        {
            _logger.LogDebug("Streaming event '{EventId}' dropped: subscriber group resolution expired", cdcEvent.EventId);
            return StreamSecurityDecision.Denied("Principal group claims expired");
        }

        TableAccessDecision pdpDecision;
        try
        {
            pdpDecision = await _decisionPoint.DecideAsync(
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

        if (!pdpDecision.IsAllowed)
        {
            _logger.LogDebug(
                "Streaming event '{EventId}' on table '{Table}' denied for subscriber '{UserSid}' by the decision point",
                cdcEvent.EventId, cdcEvent.Table.ToQualifiedName(), userSid.Value);
            return StreamSecurityDecision.Denied("Access denied by access policy");
        }

        if (!decision.IsAllowed)
        {
            if (!pdpDecision.EvaluatedByPdp)
            {
                _logger.LogDebug(
                    "Streaming event '{EventId}' on table '{Table}' denied for subscriber '{UserSid}' by consent policy",
                    cdcEvent.EventId, cdcEvent.Table.ToQualifiedName(), userSid.Value);
                return StreamSecurityDecision.Denied("Access denied by consent policy");
            }

            decision = pdpDecision;
        }

        if (!string.IsNullOrWhiteSpace(pdpDecision.MandatoryRowPredicateSql))
        {
            return StreamSecurityDecision.Denied("Virtual filters cannot be enforced on change events");
        }

        if (pdpDecision.PerCellColumns is not null)
        {
            decision = decision with
            {
                ColumnAccess = pdpDecision.ColumnAccess,
                RowDependentColumns = pdpDecision.RowDependentColumns,
                ColumnSignatures = pdpDecision.ColumnSignatures,
                PerCellColumns = pdpDecision.PerCellColumns,
                RowPolicy = pdpDecision.RowPolicy,
                CombinedRowFilterSql = pdpDecision.CombinedRowFilterSql,
                RowFilterParameters = pdpDecision.RowFilterParameters
            };
        }
        else if (pdpDecision.RowPolicy is not Autheris.Application.Policy.PolicyPredicateRowPolicy &&
                 !string.IsNullOrWhiteSpace(pdpDecision.CombinedRowFilterSql) &&
                 !string.Equals(pdpDecision.CombinedRowFilterSql, decision.CombinedRowFilterSql, StringComparison.Ordinal))
        {
            decision = decision.WithAdditionalRowFilter(pdpDecision.CombinedRowFilterSql);
        }

        // 7. In-Stream Row-Level Security Filtering (Fail-Closed, SQL three-valued logic)
        List<int>? matchedPerCellSignatures = null;
        if (decision.PerCellColumns is Autheris.Application.Policy.RowScopes.PerCellColumnPolicy perCellPolicy)
        {
            if (!perCellPolicy.TryEvaluateNarrowing(rawPayload, metadata))
            {
                return StreamSecurityDecision.Denied("Filtered by row-level security");
            }

            matchedPerCellSignatures = new List<int>(perCellPolicy.Signatures.Count);
            for (int i = 0; i < perCellPolicy.Signatures.Count; i++)
            {
                if (perCellPolicy.TryEvaluateRowForSignature(i, rawPayload, metadata))
                {
                    matchedPerCellSignatures.Add(i);
                }
            }

            if (matchedPerCellSignatures.Count == 0)
            {
                _logger.LogDebug(
                    "Streaming event '{EventId}' filtered out by per-cell signature filter for subscriber '{UserSid}'",
                    cdcEvent.EventId, userSid.Value);
                return StreamSecurityDecision.Denied("Filtered by row-level security");
            }
        }
        else
        {
            if (pdpDecision.RowPolicy is Autheris.Application.Policy.PolicyPredicateRowPolicy pdpTypedPolicy)
            {
                var rows = new List<IReadOnlyDictionary<string, object?>> { rawPayload };
                if (Autheris.Application.Services.PolicyPredicateRowEvaluator.Filter(rows, pdpTypedPolicy.Predicate, metadata).Count != 1)
                {
                    _logger.LogDebug(
                        "Streaming event '{EventId}' filtered out by typed PDP row filter for subscriber '{UserSid}'",
                        cdcEvent.EventId, userSid.Value);
                    return StreamSecurityDecision.Denied("Filtered by row-level security");
                }
            }

            if (!string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql))
            {
                // 129 (A-8, BC-129-14): a consent filter with caller attributes is evaluated typed, per event, from the recipe; the text of such a
                // decision is only a constant. Null: no attribute leaves (or the feature is off), the text evaluator decides as before.
                bool? attributeVerdict = await EvaluateAttributeFilterAsync(decision, subscriber, tenantId, metadata, rawPayload, ct).ConfigureAwait(false);
                if (!(attributeVerdict ?? MatchesStreamingRowFilter(rawPayload, decision.CombinedRowFilterSql, metadata.Dialect)))
                {
                    _logger.LogDebug(
                        "Streaming event '{EventId}' filtered out by in-stream row filter for subscriber '{UserSid}'",
                        cdcEvent.EventId, userSid.Value);
                    return StreamSecurityDecision.Denied("Filtered by row-level security");
                }
            }
        }

        // 8. In-Stream Column Masking and Redaction (Consent level + catalog sensitivity)
        var maskedResult = new Dictionary<string, object?>(rawPayload.Count, StringComparer.OrdinalIgnoreCase);
        bool maskingDisabled = _options.IsColumnMaskingDisabled;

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

            // The decision point also applies the access profiles; it can only tighten the consent level of a column (Clear < Mask < Deny).
            if (matchedPerCellSignatures is null && accessLevel != ColumnAccessLevel.Deny)
            {
                var pdpLevel = pdpDecision.GetEffectiveColumnAccess(catalogColumn.ColumnName, metadata);
                if (pdpLevel == ColumnAccessLevel.Deny || (pdpLevel == ColumnAccessLevel.Mask && accessLevel == ColumnAccessLevel.Clear))
                {
                    accessLevel = pdpLevel;
                }
            }

            switch (accessLevel)
            {
                case ColumnAccessLevel.Deny:
                    // Completely strip column from streaming payload (zero leakage)
                    continue;

                case ColumnAccessLevel.Mask:
                    if (rawValue != null && !maskingDisabled)
                    {
                        var rule = metadata.ColumnMaskingRules.TryGetValue(catalogColumn.ColumnName, out var r)
                            ? r
                            : DefaultRedactRule;

                        // SEC D-3: HMAC pseudonyms are tenant-scoped.
                        rule = Autheris.Application.Services.GatewayExecutionService.ScopeRuleForTenant(
                            rule, tenantId.Value, _options.DataMasking?.HmacKeyId);
                        maskedResult[columnName] = _maskingProvider.MaskValue(columnName, rawValue, rule);
                    }
                    else
                    {
                        maskedResult[columnName] = rawValue;
                    }
                    break;

                case ColumnAccessLevel.Clear:
                default:
                    maskedResult[columnName] = rawValue;
                    break;
            }
        }

        return StreamSecurityDecision.Allowed(maskedResult);
    }

    private async Task<TableAccessDecision> ResolveConsentDecisionAsync(
        TenantId tenantId,
        Sid userSid,
        HashSet<Sid> groupSids,
        HashSet<string> roles,
        IReadOnlySet<string> scopes,
        TableIdentifier table,
        TableMetadata metadata,
        CancellationToken ct)
    {
        if (_options.IsConsentBypassed)
        {
            return TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), rowFilterSql: null, hasUnconstrainedColumnAllow: true);
        }

        // The scope set is part of the key: a restricted and an unrestricted subscriber never share a cached decision.
        var resolverScopes = scopes.Count > 0 ? scopes : null;
        var contextHash = IConsentCacheService.ComputeSubjectContextHash(groupSids, roles, resolverScopes);
        var cached = await _cacheService.GetCachedDecisionAsync(tenantId, userSid, table, contextHash, ct).ConfigureAwait(false);
        if (cached != null)
        {
            return cached;
        }

        var now = _time.GetUtcNow();
        var allSubjects = groupSids.Append(userSid).ToList();
        // RR-L4-06: epoch snapshot BEFORE loading consents (compare-and-set on cache write)
        var loadSnapshot = await _cacheService.GetLoadSnapshotAsync(tenantId, table, ct).ConfigureAwait(false);
        var activeConsents = await _consentRepository.GetActiveConsentsForSubjectsAsync(allSubjects, table, now, tenantId, ct).ConfigureAwait(false);

        // Multi-Tenancy Isolation: Filter active consents strictly for current tenant
        var tenantConsents = activeConsents
            .Where(c => c.TenantId == tenantId)
            .ToList();

        var decision = _resolutionService.ResolveAccess(userSid, groupSids, roles, table, tenantConsents, metadata.Dialect, allUserSids: null, callerScopes: resolverScopes);

        var ttl = ConsentResolutionService.ComputeDecisionCacheTtl(ClassificationMetadata.IsTableSensitive(metadata), tenantConsents, now, _grantLimits);
        await _cacheService.SetCachedDecisionAsync(tenantId, userSid, table, decision, ttl, contextHash, loadSnapshot, ct).ConfigureAwait(false);

        return decision;
    }

    private bool IsTokenExpired(ClaimsPrincipal subscriber)
    {
        var exp = subscriber.FindFirst("exp")?.Value;
        return exp != null && (!long.TryParse(exp, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var expSeconds) ||
                               expSeconds <= _time.GetUtcNow().ToUnixTimeSeconds());
    }

    /// <summary>
    /// The verdict of a consent row filter that names caller attributes, or null when it names none. The subscriber principal is captured at
    /// subscribe time, so the event is dropped once its token has expired (<c>exp</c>), and the principal is a long-lived scope (no request memo):
    /// the value cache keeps the cost per event at one memory lookup.
    /// </summary>
    private sealed class SubjectBox
    {
        public volatile SubjectEntry? Entry;
    }

    private sealed record SubjectEntry(TenantId Tenant, Autheris.Application.Identity.Attributes.CallerSubject Subject);

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<ConsentRowFilterRecipe, IReadOnlyCollection<string>> RecipeNames = new();
    private readonly System.Runtime.CompilerServices.ConditionalWeakTable<ClaimsPrincipal, SubjectBox> Subjects = new();

    private async ValueTask<bool?> EvaluateAttributeFilterAsync(
        TableAccessDecision decision, ClaimsPrincipal subscriber, TenantId tenantId, TableMetadata metadata,
        IReadOnlyDictionary<string, object?> payload, CancellationToken ct)
    {
        if (!_callerAttributes.IsEnabled || decision.ConsentFilterRecipe is not { } recipe)
        {
            return null;
        }

        var names = RecipeNames.GetValue(recipe, static r => Autheris.Application.Identity.Attributes.CallerAttributeRecipes.Names(r));
        if (names.Count == 0)
        {
            return null;
        }

        var exp = subscriber.FindFirst("exp")?.Value;
        if (exp != null && (!long.TryParse(exp, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var expSeconds) ||
                            expSeconds <= _time.GetUtcNow().ToUnixTimeSeconds()))
        {
            return false;
        }

        try
        {
            // The subscriber principal is fixed for the subscription: its subject is built once, not per event.
            var cached = Subjects.GetValue(subscriber, _ => new SubjectBox());
            var entry = cached.Entry;
            if (entry is null || entry.Tenant != tenantId)
            {
                // One immutable pair swapped by a single reference write: a concurrent event never sees a subject with a foreign tenant.
                entry = new SubjectEntry(tenantId, _callerAttributes.CreateSubject(subscriber, tenantId, longLived: true));
                cached.Entry = entry;
            }

            var subject = entry.Subject;
            var (set, padding) = await Autheris.Application.Identity.Attributes.CallerAttributeRecipes.ResolveAsync(_callerAttributes, subject, names, ct).ConfigureAwait(false);
            var predicate = new Autheris.Application.Sql.Policy.TypedRowFilterBuilder().BuildCombined(
                recipe.Allow, recipe.Deny, default, Autheris.Application.Sql.Policy.PolicyParameterNamer.ToTargetDialect(metadata.Dialect), set, padding);
            if (predicate is null)
            {
                return true;
            }

            var rows = new List<IReadOnlyDictionary<string, object?>> { payload };
            return Autheris.Application.Services.PolicyPredicateRowEvaluator.Filter(rows, predicate, metadata).Count == 1;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError("Streaming attribute filter evaluation failed ({ExceptionType}) - failing closed", ex.GetType().Name);
            return false;
        }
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

    private static bool MatchesStreamingRowFilter(IReadOnlyDictionary<string, object?> payload, string filterSql, DatabaseDialect? dialect = null)
    {
        return StreamingRowFilterAstEvaluator.Matches(payload, filterSql, dialect);
    }
}
