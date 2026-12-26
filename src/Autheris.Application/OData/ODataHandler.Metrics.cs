namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Semantic metrics as read-only entity sets. A metric is listed when it is in the caller's semantic catalog partition and the base table
/// of every model its evaluation reads (the owners of its measures and the models its stored filters join) is in the caller's authorized
/// table set (the same decision that lists tables). The query runs through the governed metric query service, so consent, k-anonymity,
/// step-up, transport and cost rules stay as they are.
/// </summary>
public sealed partial class ODataHandler : IODataMetricEntitySetHandler
{
    internal ISemanticCatalogService? SemanticCatalog { get; init; }

    internal ISemanticMetricQueryService? MetricQueryService { get; init; }

    private bool MetricsAvailable => SemanticCatalog is not null && MetricQueryService is not null;

    /// <summary>The metric entity sets of the caller for <paramref name="tables"/>; cached on the per-principal table set by manifest version.</summary>
    private async Task<IReadOnlyList<ODataMetricEntitySet>> GetMetricEntitySetsAsync(
        ClaimsPrincipal principal, AuthorizedTableSet tables, CancellationToken ct)
    {
        if (!MetricsAvailable || !Autheris.Application.Catalog.Semantic.SemanticCatalogScope.HasStanding(principal))
        {
            return [];
        }

        try
        {
            var manifestVersion = await SemanticCatalog!.GetManifestVersionAsync(ct).ConfigureAwait(false);
            if (tables.MetricSets is { } cached && string.Equals(cached.ManifestVersion, manifestVersion, StringComparison.Ordinal))
            {
                return cached.Sets;
            }

            var metrics = await SemanticCatalog.ListMetricsAsync(null, ct).ConfigureAwait(false);
            IReadOnlyList<ODataMetricEntitySet> sets = [];
            if (metrics.Count > 0)
            {
                var models = await SemanticCatalog.ListSemanticModelsAsync(ct).ConfigureAwait(false);
                var catalogMetrics = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase);
                foreach (var metric in metrics)
                {
                    catalogMetrics.TryAdd(metric.Name, metric);
                }

                var context = new MetricVisibilityContext(tables);
                var built = new List<ODataMetricEntitySet>(metrics.Count);
                foreach (var metric in metrics)
                {
                    if (await BuildMetricEntitySetAsync(metric, models, catalogMetrics, context, ct).ConfigureAwait(false) is { } set)
                    {
                        built.Add(set);
                    }
                }

                // Two metrics whose names differ only in case cannot both be addressed: neither is listed.
                sets = built
                    .GroupBy(static s => s.EntitySetName, StringComparer.OrdinalIgnoreCase)
                    .Where(static g => g.Count() == 1)
                    .Select(static g => g.First())
                    .ToList();
            }

            tables.MetricSets = new CachedMetricSets(manifestVersion, sets);
            return sets;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Fail closed: no metric set is listed or resolvable when the semantic catalog cannot be read.
            _logger.LogWarning(ex, "Could not build the OData metric entity sets; no metric is exposed for this request.");
            return [];
        }
    }

    private async Task<ODataMetricEntitySet?> BuildMetricEntitySetAsync(
        DbtMetric metric,
        IReadOnlyList<DbtSemanticModel> models,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        MetricVisibilityContext context,
        CancellationToken ct)
    {
        if (ODataMetricEntitySets.EntitySetNameOf(metric.Name) is not { } name || context.Tables.Names.TryResolve(name, out _))
        {
            return null;
        }

        if (ODataMetricEntitySets.PlanOwners(metric, models, catalogMetrics) is not { } plan)
        {
            return null;
        }

        var visibleTables = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase);
        foreach (var model in plan.Required)
        {
            if (await context.VisibleBaseTableAsync(model, _metadataRepo, ct).ConfigureAwait(false) is not { } table)
            {
                return null;
            }

            visibleTables[model.Name] = table;
        }

        // A model only a declared dimension joins hides that dimension, not the metric.
        foreach (var dimension in plan.DeclaredDimensions ?? [])
        {
            foreach (var model in dimension.Involved)
            {
                if (!visibleTables.ContainsKey(model.Name) &&
                    await context.VisibleBaseTableAsync(model, _metadataRepo, ct).ConfigureAwait(false) is { } table)
                {
                    visibleTables[model.Name] = table;
                }
            }
        }

        return ODataMetricEntitySets.Build(metric, name, plan, visibleTables);
    }

    public async Task<ODataMetricEntitySet?> ResolveMetricEntitySetAsync(ClaimsPrincipal? principal, string entitySetName, CancellationToken ct = default)
    {
        if (!MetricsAvailable || principal?.Identity?.IsAuthenticated != true || !ODataMetricEntitySets.HasPrefix(entitySetName))
        {
            return null;
        }

        var (tables, _, _) = await GetAuthorizedTablesCoreAsync(principal, ct).ConfigureAwait(false);
        var sets = await GetMetricEntitySetsAsync(principal, tables, ct).ConfigureAwait(false);
        return sets.FirstOrDefault(s => string.Equals(s.EntitySetName, entitySetName, StringComparison.OrdinalIgnoreCase));
    }

    public async Task<ODataQueryResult> ExecuteMetricEntitySetQueryAsync(
        ClaimsPrincipal? principal,
        string serviceRootUrl,
        ODataMetricEntitySet entitySet,
        ODataMetricQueryOptions options,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceRootUrl);
        ArgumentNullException.ThrowIfNull(entitySet);
        ArgumentNullException.ThrowIfNull(options);

        if (!MetricsAvailable || principal?.Identity?.IsAuthenticated != true)
        {
            return MetricDenied();
        }

        if (options.Top is < 0)
        {
            return Error(400, ODataErrorCodes.InvalidQueryOption, "The query parameter '$top' must be a non-negative integer.");
        }

        // $select picks the dimensions to group by; without it the set groups by every dimension it declares.
        var selectedDimensions = new List<ODataMetricDimension>();
        if (options.Select is not null)
        {
            var fields = options.Select.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (fields.Length == 0)
            {
                return Error(400, ODataErrorCodes.InvalidQueryOption, "The query parameter '$select' must specify at least one property.");
            }

            foreach (var field in fields)
            {
                if (entitySet.IsValueProperty(field))
                {
                    continue;
                }

                if (entitySet.FindDimension(field) is not { } dimension)
                {
                    return Error(400, ODataErrorCodes.InvalidQueryOption, "The query parameter '$select' names a property the entity set does not have.");
                }

                if (!selectedDimensions.Contains(dimension))
                {
                    selectedDimensions.Add(dimension);
                }
            }
        }
        else
        {
            selectedDimensions.AddRange(entitySet.Dimensions);
        }

        IReadOnlyList<TableOrderBy>? orderBy = null;
        if (options.OrderBy is not null)
        {
            if (!TryParseOrderBy(options.OrderBy, out var parsedOrder, out var orderError))
            {
                return Error(400, ODataErrorCodes.InvalidQueryOption, orderError);
            }

            var ordered = new List<TableOrderBy>(parsedOrder.Count);
            foreach (var item in parsedOrder)
            {
                if (entitySet.IsValueProperty(item.Column))
                {
                    ordered.Add(new TableOrderBy(entitySet.MetricName, item.Descending));
                }
                else if (selectedDimensions.FirstOrDefault(d => string.Equals(d.Name, item.Column, StringComparison.OrdinalIgnoreCase)) is { } dimension)
                {
                    ordered.Add(new TableOrderBy(dimension.Name, item.Descending));
                }
                else
                {
                    return Error(400, ODataErrorCodes.InvalidQueryOption, "The query parameter '$orderby' names a property the result does not have.");
                }
            }

            orderBy = ordered;
        }

        // $filter applies to the rows before aggregation, so it may name the declared dimensions only (no filter on the metric value).
        TableFilterClause? where = null;
        if (!string.IsNullOrWhiteSpace(options.Filter))
        {
            try
            {
                where = ParseFilter(options.Filter);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "Invalid OData $filter expression for metric entity set {EntitySet}.", entitySet.EntitySetName);
                return Error(400, ODataErrorCodes.InvalidQueryOption, "Invalid $filter expression.");
            }

            foreach (var column in where.ReferencedColumns)
            {
                if (entitySet.FindDimension(column) is null)
                {
                    return Error(400, ODataErrorCodes.InvalidQueryOption, "The query parameter '$filter' may only reference dimension properties of the entity set.");
                }
            }
        }

        var effectiveTop = options.Top.HasValue ? Math.Clamp(options.Top.Value, 0, ResolveMaxTop(RowLimits)) : ResolveDefaultTop(RowLimits);
        var groupBy = selectedDimensions.Select(static d => d.Name).ToList();

        MetricQueryResult result;
        try
        {
            var guard = ScopeGuard ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;
            (result, effectiveTop) = await guard.RunAsync(
                principal,
                apiKey: null,
                Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.ResolveClientIp(ClientIpResolver),
                async (lease, scopedCt) =>
                {
                    var scopedTop = effectiveTop > 0 ? Math.Clamp(lease.ClampRows(effectiveTop), 1, effectiveTop) : 0;
                    var request = new MetricQueryRequest(
                        [entitySet.MetricName],
                        groupBy.Count > 0 ? groupBy : null,
                        where,
                        TimeGranularity: null,
                        OrderBy: orderBy,
                        Limit: Math.Max(1, scopedTop));
                    var queried = await MetricQueryService!.QueryMetricsAsync(principal, request, scopedCt).ConfigureAwait(false);
                    return (queried, scopedTop);
                },
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return MapMetricException(ex, entitySet, ct);
        }

        var rows = new List<IReadOnlyDictionary<string, object?>>(effectiveTop == 0 ? 0 : Math.Min(result.Groups.Count, effectiveTop));
        if (effectiveTop > 0)
        {
            foreach (var group in result.Groups.Take(effectiveTop))
            {
                rows.Add(MapMetricRow(entitySet, selectedDimensions, group));
            }
        }

        var payload = new Dictionary<string, object?>
        {
            ["@odata.context"] = $"{serviceRootUrl.TrimEnd('/')}/$metadata#{entitySet.EntitySetName}",
            ["value"] = rows
        };

        return new ODataQueryResult(
            Success: true,
            StatusCode: 200,
            Payload: payload,
            Truncated: effectiveTop > 0 && (result.Metadata.Truncated || result.Groups.Count > effectiveTop));
    }

    private static IReadOnlyDictionary<string, object?> MapMetricRow(
        ODataMetricEntitySet entitySet, IReadOnlyList<ODataMetricDimension> dimensions, AggregationGroupRow group)
    {
        var row = new Dictionary<string, object?>(dimensions.Count + 1, StringComparer.Ordinal);
        foreach (var dimension in dimensions)
        {
            var value = GroupValue(group.GroupKey, dimension.Name);
            row[dimension.Name] = dimension.IsTime ? ToDateTimeOffset(value) : value;
        }

        var metricValue = GroupValue(group.Aggregates, entitySet.MetricName);
        row[entitySet.MetricName] = entitySet.ValueEdmType == "Edm.Int64" ? ToInt64(metricValue) : metricValue;
        return row;
    }

    /// <summary>The value of a key; a time dimension may come back with its grain suffix (<c>name__day</c>).</summary>
    private static object? GroupValue(IReadOnlyDictionary<string, object?> values, string name)
    {
        if (values.TryGetValue(name, out var exact))
        {
            return exact;
        }

        foreach (var (key, value) in values)
        {
            if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase) ||
                key.StartsWith(name + "__", StringComparison.OrdinalIgnoreCase))
            {
                return value;
            }
        }

        return null;
    }

    private static object? ToDateTimeOffset(object? value) => value switch
    {
        DateTimeOffset dto => dto,
        DateTime dt => new DateTimeOffset(dt.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(dt, DateTimeKind.Utc) : dt.ToUniversalTime()),
        DateOnly d => new DateTimeOffset(d.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc)),
        string s when DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed) => parsed,
        _ => value
    };

    private static object? ToInt64(object? value) => value switch
    {
        null => null,
        long l => l,
        int i => (long)i,
        decimal m when m == decimal.Truncate(m) => (long)m,
        double d when d == Math.Truncate(d) && d is >= long.MinValue and <= long.MaxValue => (long)d,
        _ => value
    };

    private ODataQueryResult MetricDenied() =>
        Error(403, "ACCESS_DENIED", GenericDenied);

    /// <summary>Maps a metric query failure to the table vocabulary with fixed texts (no metric, table or column names).</summary>
    private ODataQueryResult MapMetricException(Exception ex, ODataMetricEntitySet entitySet, CancellationToken ct)
    {
        switch (ex)
        {
            case ScopeConcurrencyExceededException sc:
                return Error(429, "SCOPE_CONCURRENCY_EXCEEDED", "Too many concurrent queries are active for this client scope. Retry later.", sc.RetryAfterSeconds);
            case GatewayThrottledException th:
                return Error(429, ODataErrorCodes.TooManyRequests, ODataErrorCodes.TooManyRequestsMessage, th.RetryAfterSeconds);
            case HitLStepUpRequiredException stepUp:
                _logger.LogInformation("OData metric query for {EntitySet} requires HitL step-up approval (TicketId={TicketId}).", entitySet.EntitySetName, stepUp.TicketId);
                return new ODataQueryResult(
                    Success: false,
                    StatusCode: 403,
                    Payload: ODataResponseFormatter.FormatErrorResponse(HitLStepUpRequiredException.Code, HitLStepUpRequiredException.FixedMessage, stepUp.TicketId),
                    ErrorCode: HitLStepUpRequiredException.Code,
                    ErrorMessage: HitLStepUpRequiredException.FixedMessage);
            case TransportNotAllowedException:
                return Error(403, TransportNotAllowedException.Code, "Access to the data source is not allowed over this transport.");
            case GatewayUnauthorizedException:
                return Error(401, "UNAUTHORIZED", ODataErrorCodes.UnauthorizedMessage);
            case GatewaySecurityException { ErrorCode: "RESPONSE_TOO_LARGE" }:
                return Error(400, ODataErrorCodes.ResponseTooLarge, ODataErrorCodes.FixedMessage(ODataErrorCodes.ResponseTooLarge)!);
            case GatewaySecurityException or KeyNotFoundException:
                // Denied, removed and unknown metrics are one answer; the reason stays in the log and the service's audit entry.
                _logger.LogWarning("OData metric query for {EntitySet} denied: {ExceptionType}", entitySet.EntitySetName, ex.GetType().Name);
                return MetricDenied();
            case HttpPageLimitExceededException pages:
                _logger.LogWarning("OData metric query for {EntitySet} rejected: {Message}", entitySet.EntitySetName, pages.Message);
                return Error(400, pages.ErrorCode, pages.Message);
            case GatewayInvalidQueryException or ArgumentException:
                _logger.LogWarning("OData metric query for {EntitySet} rejected: {Message}", entitySet.EntitySetName, ex.Message);
                return Error(400, ODataErrorCodes.InvalidQueryOption, ODataErrorCodes.InvalidQueryMessage);
            case GatewayNotImplementedException:
                return Error(501, ODataErrorCodes.NotImplemented, ODataErrorCodes.NotImplementedMessage);
        }

        if (ct.IsCancellationRequested)
        {
            return Error(499, ODataErrorCodes.ClientClosedRequest, ODataErrorCodes.FixedMessage(ODataErrorCodes.ClientClosedRequest)!);
        }

        switch (Autheris.Application.Common.DataAccessErrorClassifier.Classify(ex))
        {
            case Autheris.Application.Common.DataAccessErrorKind.Timeout:
                _logger.LogWarning(ex, "OData metric query for {EntitySet} timed out.", entitySet.EntitySetName);
                return Error(504, ODataErrorCodes.ExecutionTimeout, ODataErrorCodes.FixedMessage(ODataErrorCodes.ExecutionTimeout)!, TimeoutRetryAfterSeconds);
            case Autheris.Application.Common.DataAccessErrorKind.Unavailable:
                _logger.LogWarning(ex, "OData metric query for {EntitySet} failed with a transient data source error.", entitySet.EntitySetName);
                return Error(503, ODataErrorCodes.ServiceUnavailable, ODataErrorCodes.FixedMessage(ODataErrorCodes.ServiceUnavailable)!, UnavailableRetryAfterSeconds);
        }

        _logger.LogError(ex, "OData metric query for {EntitySet} failed unexpectedly.", entitySet.EntitySetName);
        var message = _verboseErrors ? ex.Message : "The data access request could not be processed. Contact support.";
        return Error(500, "INTERNAL_ERROR", message);
    }

    /// <summary>Cache key part of the metric sets (empty when there are none, so table-only keys stay as they were).</summary>
    private static string ComputeMetricShapeHash(IReadOnlyList<ODataMetricEntitySet> metricSets)
    {
        if (metricSets.Count == 0)
        {
            return string.Empty;
        }

        var sb = new System.Text.StringBuilder();
        foreach (var set in metricSets)
        {
            sb.Append(set.EntitySetName).Append('\0').Append(set.ValueEdmType).Append('\0').Append(set.Description).Append('\0');
            foreach (var dimension in set.Dimensions)
            {
                sb.Append(dimension.Name).Append('\0').Append(dimension.EdmType).Append('\0').Append(dimension.Description).Append('\0');
            }

            sb.Append('\n');
        }

        var hash = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sb.ToString()));
        return ":m" + Convert.ToHexStringLower(hash);
    }

    /// <summary>Metric sets cached on the per-principal authorized table set, valid for one manifest version.</summary>
    private sealed record CachedMetricSets(string ManifestVersion, IReadOnlyList<ODataMetricEntitySet> Sets);

    /// <summary>Base table resolution of one build: each model is resolved once and must be in the caller's authorized table set.</summary>
    private sealed class MetricVisibilityContext(AuthorizedTableSet tables)
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _authorized = tables
            .GroupBy(static t => t.Identifier)
            .ToDictionary(static g => g.Key, static g => g.First());

        private readonly Dictionary<string, TableMetadata?> _byModel = new(StringComparer.OrdinalIgnoreCase);

        public AuthorizedTableSet Tables { get; } = tables;

        public async Task<TableMetadata?> VisibleBaseTableAsync(
            DbtSemanticModel model, Autheris.Application.Common.Interfaces.ITableMetadataRepository repository, CancellationToken ct)
        {
            if (_byModel.TryGetValue(model.Name, out var known))
            {
                return known;
            }

            // The same resolution the metric query uses; the table it picks must be one the caller sees (with the caller's columns).
            var resolved = await new SemanticBaseTableResolver(repository).TryResolveAsync(model, isVisible: null, ct).ConfigureAwait(false);
            var visible = resolved is not null && _authorized.TryGetValue(resolved.Identifier, out var view) ? view : null;
            _byModel[model.Name] = visible;
            return visible;
        }
    }
}
