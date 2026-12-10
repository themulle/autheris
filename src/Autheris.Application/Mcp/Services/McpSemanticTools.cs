namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;

public static class McpSemanticTools
{
    public const string ListMetrics = "list_metrics";
    public const string DescribeMetric = "describe_metric";
    public const string QueryMetrics = "query_metrics";

    public static readonly TableIdentifier SemanticCatalogTable = new("governance", "catalog", "semantic_metrics");

    public static bool IsSemanticTool(string? toolName) =>
        string.Equals(toolName, ListMetrics, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, DescribeMetric, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, QueryMetrics, StringComparison.OrdinalIgnoreCase);

    public static bool ReadsRows(string? toolName) =>
        string.Equals(toolName, QueryMetrics, StringComparison.OrdinalIgnoreCase);

    private static readonly JsonSerializerOptions IndentedOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static IEnumerable<McpToolDefinition> Definitions()
    {
        yield return new McpToolDefinition(
            Name: ListMetrics,
            Description: "Lists the governed business metrics of the dbt Semantic Layer whose semantic models you can discover (name, type, label, description and unit; administrators of the manifest get the full definition). Optional filter by dataset or semantic model. describe_dataset on a semantic model lists its dimensions and measures.",
            InputJsonSchema: """
            {
              "type": "object",
              "properties": {
                "dataset": { "type": "string", "description": "Optional dataset/model name filter." }
              }
            }
            """,
            TargetGraphQLOperation: ListMetrics,
            TargetTable: SemanticCatalogTable);

        yield return new McpToolDefinition(
            Name: DescribeMetric,
            Description: "Describes a business metric of a semantic model you can discover: name, calculation type, label, description and unit. Administrators of the manifest also get the formula/expression, dimensions, underlying measures and filter predicates; everybody else finds the dimensions and measures with describe_dataset on the metric's semantic model.",
            InputJsonSchema: """
            {
              "type": "object",
              "required": ["metric"],
              "properties": {
                "metric": { "type": "string", "description": "Name of the metric (e.g. 'monthly_recurring_revenue')." }
              }
            }
            """,
            TargetGraphQLOperation: DescribeMetric,
            TargetTable: SemanticCatalogTable);

        yield return new McpToolDefinition(
            Name: QueryMetrics,
            Description: "Executes one or more governed dbt Semantic Layer business metrics with optional dimensions (groupBy), filter predicate, and time granularity. Supports simple, cumulative, ratio and derived metrics (a ratio or derived metric computes its input metrics under the same governance). Enforces caller RLS, column masking, and k-anonymity minimum group size." + McpErrorCodes.ErrorsSentence("METRIC_NOT_FOUND", "INVALID_METRIC_QUERY", "TOKEN_BUDGET_EXCEEDED"),
            InputJsonSchema: """
            {
              "type": "object",
              "required": ["metrics"],
              "properties": {
                "metrics": {
                  "type": "array",
                  "items": { "type": "string" },
                  "description": "One or more semantic metric names to compute."
                },
                "groupBy": {
                  "type": "array",
                  "items": { "type": "string" },
                  "description": "Optional dimension names to group by."
                },
                "where": {
                  "type": "string",
                  "description": "Optional SQL/filter predicate on allowed dimensions."
                },
                "timeGranularity": {
                  "type": "string",
                  "description": "Optional time granularity (e.g. 'day', 'week', 'month', 'quarter', 'year')."
                },
                "limit": {
                  "type": "integer",
                  "description": "Maximum number of groups to return."
                }
              }
            }
            """,
            TargetGraphQLOperation: QueryMetrics,
            TargetTable: SemanticCatalogTable);
    }

    /// <summary>
    /// The discovery decision on catalog objects for the caller (<c>IDiscoveryService.FilterDiscoverableAsync</c>): the subset of the candidates
    /// the caller may discover. A metric is shown only when every semantic model it is computed from is in that subset.
    /// </summary>
    public delegate ValueTask<IReadOnlySet<TableIdentifier>> DiscoverableFilter(IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct);

    /// <summary>
    /// <c>list_metrics</c>: the metrics of the caller's tenant whose semantic models the caller can discover (<paramref name="discoverable"/>;
    /// without it a caller who is no manifest administrator gets nothing).
    /// </summary>
    public static async Task<string> ExecuteListMetricsAsync(
        ISemanticCatalogService catalog,
        ClaimsPrincipal? principal,
        SemanticTenancy tenancy,
        string? argumentsJson,
        DiscoverableFilter? discoverable = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(tenancy);

        string? datasetFilter = null;
        if (!string.IsNullOrWhiteSpace(argumentsJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(argumentsJson);
                if (doc.RootElement.TryGetProperty("dataset", out var dsProp) && dsProp.ValueKind == JsonValueKind.String)
                {
                    datasetFilter = dsProp.GetString();
                }
            }
            catch (JsonException)
            {
            }
        }

        // A1-3 / A1-6: the caller's own tenant partition (no SID or no tenant standing = nothing); descriptive fields unless administrator.
        var tenant = tenancy.ResolveCallerTenant(principal);
        IReadOnlyList<DbtMetric> metrics = tenant is { } t
            ? await DiscoverableMetricsAsync(
                await catalog.ListMetricsAsync(datasetFilter, t, ct).ConfigureAwait(false), catalog, t, principal, discoverable, ct).ConfigureAwait(false)
            : [];
        return JsonSerializer.Serialize(new
        {
            total = metrics.Count,
            metrics = SemanticMetricCatalogProjection.Project(metrics, principal)
        }, IndentedOptions);
    }

    /// <summary>
    /// <c>describe_metric</c>: a metric whose semantic model the caller cannot discover answers <c>METRIC_NOT_FOUND</c>, exactly like an unknown name.
    /// </summary>
    public static async Task<string> ExecuteDescribeMetricAsync(
        ISemanticCatalogService catalog,
        ClaimsPrincipal? principal,
        SemanticTenancy tenancy,
        string? argumentsJson,
        DiscoverableFilter? discoverable = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(tenancy);

        string? metricName = null;
        if (!string.IsNullOrWhiteSpace(argumentsJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(argumentsJson);
                if (doc.RootElement.TryGetProperty("metric", out var mProp) && mProp.ValueKind == JsonValueKind.String)
                {
                    metricName = mProp.GetString();
                }
            }
            catch (JsonException)
            {
            }
        }

        if (string.IsNullOrWhiteSpace(metricName))
        {
            return McpToolError.Serialize("INVALID_PARAMS", "Argument 'metric' is required.");
        }

        var tenant = tenancy.ResolveCallerTenant(principal);
        var metric = tenant is { } t
            ? await catalog.GetMetricAsync(metricName, t, ct).ConfigureAwait(false)
            : null;
        if (metric != null &&
            (await DiscoverableMetricsAsync([metric], catalog, tenant!.Value, principal, discoverable, ct).ConfigureAwait(false)).Count == 0)
        {
            metric = null;
        }

        if (metric == null)
        {
            return McpToolError.Serialize(McpErrorCodes.MetricNotFound, string.Empty);
        }

        return JsonSerializer.Serialize(SemanticMetricCatalogProjection.ProjectOne(metric, principal), IndentedOptions);
    }

    /// <summary>
    /// The metrics of <paramref name="metrics"/> the caller may see: a manifest administrator sees every metric of the tenant; any other caller
    /// only a metric every semantic model of which (the models the query path computes it from, ratio and derived inputs included) is
    /// discoverable for the caller, the decision <c>describe_dataset</c> and the catalog search make. No filter, a metric that cannot be
    /// planned, and any failure yield nothing (fail closed).
    /// </summary>
    internal static async Task<IReadOnlyList<DbtMetric>> DiscoverableMetricsAsync(
        IReadOnlyList<DbtMetric> metrics,
        ISemanticCatalogService catalog,
        TenantId catalogTenant,
        ClaimsPrincipal? principal,
        DiscoverableFilter? discoverable,
        CancellationToken ct)
    {
        if (metrics.Count == 0 || SemanticMetricCatalogProjection.SeesDefinitionDetails(principal))
        {
            return metrics;
        }

        var callerTenant = principal is null ? default : McpCatalogVisibility.SafeTenantId(principal);
        if (discoverable is null || string.IsNullOrWhiteSpace(callerTenant.Value))
        {
            return [];
        }

        try
        {
            var models = await catalog.ListSemanticModelsAsync(catalogTenant, ct).ConfigureAwait(false);
            if (models.Count == 0)
            {
                return [];
            }

            var catalogMetrics = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase);
            foreach (var m in await catalog.ListMetricsAsync(null, catalogTenant, ct).ConfigureAwait(false))
            {
                catalogMetrics.TryAdd(m.Name, m);
            }

            var modelsByMetric = new List<(DbtMetric Metric, TableIdentifier[] Models)>(metrics.Count);
            var candidates = new HashSet<TableIdentifier>();
            foreach (var metric in metrics)
            {
                if (ModelObjectsOf(metric, models, catalogMetrics, callerTenant) is { Length: > 0 } ids)
                {
                    modelsByMetric.Add((metric, ids));
                    candidates.UnionWith(ids);
                }
            }

            if (candidates.Count == 0)
            {
                return [];
            }

            var visible = await discoverable(candidates, ct).ConfigureAwait(false);
            var result = new List<DbtMetric>(modelsByMetric.Count);
            foreach (var (metric, ids) in modelsByMetric)
            {
                if (Array.TrueForAll(ids, visible.Contains))
                {
                    result.Add(metric);
                }
            }

            return result;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }
    }

    /// <summary>The catalog objects of the semantic models <paramref name="metric"/> is computed from; empty when it cannot be planned.</summary>
    private static TableIdentifier[] ModelObjectsOf(
        DbtMetric metric,
        IReadOnlyList<DbtSemanticModel> models,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        TenantId callerTenant)
    {
        try
        {
            var plan = SemanticMetricUnitPlanner.Plan([metric], models, catalogMetrics);
            var ids = new HashSet<TableIdentifier>();
            foreach (var measure in plan.AllRequiredMeasures.Values)
            {
                ids.Add(SemanticVirtualTables.IdentifierFor(callerTenant, measure.Model.Name));
            }

            return [.. ids];
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or KeyNotFoundException)
        {
            return [];
        }
    }

    /// <summary>
    /// The metric names of a <c>query_metrics</c> call (<c>metrics</c> as array or string, else <c>metric</c>). Shared by the executor
    /// and the guardrail's four-eyes resolution, so both see the same metrics.
    /// </summary>
    public static IReadOnlyList<string> MetricNamesArgument(JsonElement root)
    {
        var metrics = new List<string>();
        if (root.TryGetProperty("metrics", out var mProp))
        {
            if (mProp.ValueKind == JsonValueKind.Array)
            {
                metrics.AddRange(mProp.EnumerateArray()
                    .Where(e => e.ValueKind == JsonValueKind.String)
                    .Select(e => e.GetString()!)
                    .Where(s => !string.IsNullOrWhiteSpace(s)));
            }
            else if (mProp.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(mProp.GetString()))
            {
                metrics.Add(mProp.GetString()!);
            }
        }
        else if (root.TryGetProperty("metric", out var singleProp) && singleProp.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(singleProp.GetString()))
        {
            metrics.Add(singleProp.GetString()!);
        }

        return metrics;
    }

    /// <summary>The parsed arguments of a <c>query_metrics</c> call.</summary>
    internal sealed record QueryMetricsArguments(
        IReadOnlyList<string> Metrics,
        IReadOnlyList<string>? GroupBy,
        string? Where,
        string? TimeGranularity,
        int? Limit,
        string? PreferredBackend);

    /// <summary>
    /// Parses the arguments of a <c>query_metrics</c> call. Shared by the executor and the guardrail, so both decide the same request.
    /// Returns the error result for arguments the executor refuses without reading data, otherwise null.
    /// </summary>
    internal static string? TryParseQueryMetricsArguments(string? argumentsJson, out QueryMetricsArguments arguments)
    {
        var metrics = new List<string>();
        List<string>? groupBy = null;
        string? whereSql = null;
        string? timeGranularity = null;
        int? limit = null;
        string? preferredBackend = null;
        arguments = new QueryMetricsArguments(metrics, null, null, null, null, null);

        if (!string.IsNullOrWhiteSpace(argumentsJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(argumentsJson);
                var root = doc.RootElement;

                metrics.AddRange(MetricNamesArgument(root));

                if (root.TryGetProperty("groupBy", out var gProp) && gProp.ValueKind == JsonValueKind.Array)
                {
                    groupBy = gProp.EnumerateArray()
                        .Where(e => e.ValueKind == JsonValueKind.String)
                        .Select(e => e.GetString()!)
                        .Where(s => !string.IsNullOrWhiteSpace(s))
                        .ToList();
                }

                if (root.TryGetProperty("where", out var wProp) && wProp.ValueKind == JsonValueKind.String)
                {
                    whereSql = wProp.GetString();
                }

                if (root.TryGetProperty("timeGranularity", out var tgProp) && tgProp.ValueKind == JsonValueKind.String)
                {
                    timeGranularity = tgProp.GetString();
                }

                if (root.TryGetProperty("limit", out var lProp) && lProp.TryGetInt32(out var lVal))
                {
                    limit = lVal;
                }

                if (root.TryGetProperty("preferredBackend", out var pbProp) && pbProp.ValueKind == JsonValueKind.String)
                {
                    preferredBackend = pbProp.GetString();
                }
                else if (root.TryGetProperty("backend", out var bProp) && bProp.ValueKind == JsonValueKind.String)
                {
                    preferredBackend = bProp.GetString();
                }
            }
            catch (JsonException)
            {
                return McpToolError.Serialize("INVALID_JSON", "Arguments must be valid JSON.");
            }
        }

        if (metrics.Count == 0)
        {
            return McpToolError.Serialize("INVALID_PARAMS", "Argument 'metrics' is required.");
        }

        arguments = new QueryMetricsArguments(metrics, groupBy, whereSql, timeGranularity, limit, preferredBackend);
        return null;
    }

    /// <summary>The governed metric request of parsed <c>query_metrics</c> arguments; an invalid filter throws.</summary>
    internal static MetricQueryRequest ToMetricQueryRequest(QueryMetricsArguments arguments, int? limit)
    {
        TableFilterClause? whereClause = !string.IsNullOrWhiteSpace(arguments.Where)
            ? TableFilterClause.FromTrinoText(arguments.Where, Array.Empty<string>())
            : null;
        return new MetricQueryRequest(arguments.Metrics, arguments.GroupBy, whereClause, arguments.TimeGranularity, Limit: limit)
        {
            PreferredBackend = arguments.PreferredBackend
        };
    }

    /// <summary>Whether a <c>query_metrics</c> failure is answered with a stable metric code (anything else propagates).</summary>
    internal static bool IsMappedMetricQueryFailure(Exception ex) =>
        ex is not TransportNotAllowedException and (GatewaySecurityException or GatewayInvalidQueryException or KeyNotFoundException or ArgumentException);

    public static async Task<string> ExecuteQueryMetricsAsync(
        ISemanticMetricQueryService metricQueryService,
        ClaimsPrincipal principal,
        string? argumentsJson,
        int rowCap = McpRowCap.DefaultCap,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(metricQueryService);
        ArgumentNullException.ThrowIfNull(principal);

        if (TryParseQueryMetricsArguments(argumentsJson, out var arguments) is { } argumentError)
        {
            return argumentError;
        }

        var limit = arguments.Limit;
        try
        {
            // Mcp:MaxResultRows bounds the groups like the rows of the other tools: a client limit lowers the cap, never raises it,
            // and an absent or non-positive limit means the cap, never unbounded.
            var cap = Math.Max(1, rowCap);
            var effectiveLimit = limit is > 0 ? Math.Min(limit.Value, cap) : cap;
            var capSetLimit = limit is not > 0 || limit.Value > cap;
            var result = await metricQueryService.QueryMetricsAsync(
                principal,
                ToMetricQueryRequest(arguments, effectiveLimit),
                ct).ConfigureAwait(false);

            // Aggregation on a masked column is refused by the governed service, so a returned result carries no masked values.
            McpResultMasking.Report(false);
            if (!capSetLimit || !result.Metadata.Truncated)
            {
                return JsonSerializer.Serialize(result, IndentedOptions);
            }

            // The cap cut groups that existed: the same top-level signal as the other row tools, no count of the cut groups.
            var node = JsonSerializer.SerializeToNode(result, IndentedOptions)!.AsObject();
            node["truncated"] = true;
            node["rowCap"] = cap;
            return node.ToJsonString(IndentedOptions);
        }
        catch (Exception ex) when (IsMappedMetricQueryFailure(ex))
        {
            // The stable code only: unknown, denied and unresolvable metrics are one answer, and the exception message never reaches the result.
            return McpToolError.MapMetricQueryFailure(ex);
        }
    }
}
