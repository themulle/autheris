namespace Autheris.Application.Analytics;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Request to execute one or more governed dbt Semantic Layer metrics (#38).
/// </summary>
public sealed record MetricQueryRequest(
    IReadOnlyList<string> Metrics,
    IReadOnlyList<string>? GroupBy = null,
    TableFilterClause? Where = null,
    string? TimeGranularity = null,
    IReadOnlyList<TableOrderBy>? OrderBy = null,
    int? Limit = null,
    SmallGroupStrategy? SmallGroupStrategyOverride = null)
{
    /// <summary>
    /// Typed filter of the GraphQL surface (#112 A-8). Built into a clause after the base table is resolved; mutually exclusive with
    /// <see cref="Where"/> (REST and MCP keep the text filter).
    /// </summary>
    public Autheris.Application.Sql.Tree.TreeFilter? TypedWhere { get; init; }

    /// <summary>
    /// Optional WebSQL result cache participation. When null, the metric query executes uncached.
    /// </summary>
    public Autheris.Application.Sql.ResultCache.WebSqlResultCacheRequest? ResultCache { get; init; }

    /// <summary>
    /// Optional execution backend selector (<c>sql_engine</c>, <c>databricks_metric_view</c>, or <c>auto</c>/null).
    /// When set to a concrete backend, routing fails closed if that backend cannot or is not allowed to serve the query.
    /// </summary>
    public string? PreferredBackend { get; init; }

    /// <summary>
    /// Plans the query without reading data (the WebSQL dry run): metric resolution, consent, column access, masking, the negated-filter
    /// guard and backend routing run exactly as for an execution and refuse with the same exceptions; then no backend, cache or time spine
    /// is contacted, no step-up ticket is opened and the result carries no groups.
    /// </summary>
    public bool PlanOnly { get; init; }
}

/// <summary>
/// Governed execution result for a semantic metric query, including manifest version provenance and k-anonymity metadata (#38).
/// </summary>
public sealed record MetricQueryResult(
    IReadOnlyList<string> Metrics,
    string ManifestVersion,
    IReadOnlyList<AggregationGroupRow> Groups,
    AggregationGroupRow? Totals,
    AggregationMetadata Metadata,
    IReadOnlyDictionary<string, Autheris.Application.Catalog.Semantic.MetricDefinitionSummary> MetricDefinitions)
{
    /// <summary>Static value kind per requested metric (count INT, ratio and derived DECIMAL, otherwise from the function and column type). For the typed surface only: REST and MCP output is unchanged.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyDictionary<string, AggregateValueKind> MetricValueKinds { get; init; } = new Dictionary<string, AggregateValueKind>();

    /// <summary>Static value kind per group-by column.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyDictionary<string, AggregateValueKind> DimensionValueKinds { get; init; } = new Dictionary<string, AggregateValueKind>();

    /// <summary>Execution backend that answered this semantic query (<c>sql_engine</c>, <c>databricks_metric_view</c>, <c>delegated_bi_model</c>).</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? Backend { get; init; }

    /// <summary>Row-rule enforcement mode (<c>autheris_gateway</c>, <c>hybrid</c>, <c>backend_native</c>).</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? Enforcement { get; init; }

    /// <summary>Governed dataset facts for each semantic model involved in the query (metadata only, never values).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<Autheris.Application.Sql.Tree.DatasetAccessFacts>? DatasetFacts { get; init; }

    public bool Suppressed => Metadata.Suppressed;
    public int SuppressedGroupsCount => Metadata.SuppressedGroupsCount;
    public long SuppressedRowsCount => Metadata.SuppressedRowsCount;
    public int MinimumGroupSize => Metadata.MinimumGroupSize;
    public bool MergedIntoOther => Metadata.MergedIntoOther;
}

/// <summary>
/// Compiles and executes dbt Semantic Layer metric queries through the governed aggregation pipeline (#38).
/// </summary>
public interface ISemanticMetricQueryService
{
    Task<MetricQueryResult> QueryMetricsAsync(
        ClaimsPrincipal principal,
        MetricQueryRequest request,
        CancellationToken ct = default);
}
