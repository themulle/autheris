namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Stable wire identifiers for the execution backend answering a semantic object or query.
/// </summary>
public static class SemanticBackendKind
{
    /// <summary>SQL source evaluated by the Autheris governed SQL/aggregation engine.</summary>
    public const string SqlEngine = "sql_engine";

    /// <summary>Databricks metric view with native <c>MEASURE()</c> pushdown.</summary>
    public const string DatabricksMetricView = "databricks_metric_view";

    /// <summary>Delegated external BI semantic model (extensibility slot for future BI connectors).</summary>
    public const string DelegatedBiModel = "delegated_bi_model";
}

/// <summary>
/// Stable wire identifiers describing where row-level governance rules are enforced for a semantic object.
/// </summary>
public static class SemanticEnforcementMode
{
    /// <summary>Autheris gateway enforces consent, RLS row filters, masking, and minimum group size.</summary>
    public const string AutherisGateway = "autheris_gateway";

    /// <summary>Autheris enforces consent, RLS, and minimum group size while pushing measure computation down to the backend.</summary>
    public const string Hybrid = "hybrid";

    /// <summary>Row rules are enforced natively by the delegated BI backend.</summary>
    public const string BackendNative = "backend_native";
}

/// <summary>
/// Describes which backend answers queries for a semantic object and who enforces row rules.
/// </summary>
public sealed record SemanticBackendDescriptor(
    string Backend,
    string Enforcement,
    string? TargetRelation = null);

/// <summary>
/// Resolves the backend and enforcement descriptor for a semantic model and its backing table metadata.
/// </summary>
public static class SemanticBackendResolver
{
    public static SemanticBackendDescriptor Resolve(DbtSemanticModel? model, TableMetadata? baseTable)
    {
        if (baseTable is not null && baseTable.Table.ObjectKind == DiscoveryObjectKind.MetricView)
        {
            return new SemanticBackendDescriptor(
                SemanticBackendKind.DatabricksMetricView,
                SemanticEnforcementMode.Hybrid,
                baseTable.Identifier.ToString());
        }

        if (baseTable is not null && baseTable.DataSourceType is DataSourceType.HttpDeclarative or DataSourceType.HttpPlugin)
        {
            return new SemanticBackendDescriptor(
                SemanticBackendKind.DelegatedBiModel,
                SemanticEnforcementMode.BackendNative,
                baseTable.Identifier.ToString());
        }

        return new SemanticBackendDescriptor(
            SemanticBackendKind.SqlEngine,
            SemanticEnforcementMode.AutherisGateway,
            baseTable?.Identifier.ToString() ?? model?.NodeRelation);
    }
}

/// <summary>
/// A directed entity join step between two semantic models.
/// </summary>
public sealed record SemanticModelJoin(
    string LeftModel,
    string RightModel,
    string EntityName,
    string LeftColumn,
    string RightColumn,
    string JoinType);

/// <summary>
/// Measure paired with the semantic model that owns it.
/// </summary>
public sealed record ResolvedSemanticMeasure(
    DbtSemanticModel Model,
    DbtMeasure Measure);

/// <summary>
/// Candidate Databricks metric view evaluated for answering a semantic query plan, together with its merged PDP governance
/// decision and import/runtime consistency status.
/// </summary>
internal sealed record MetricViewCandidate(
    TableMetadata Table,
    TableAccessDecision? Decision,
    bool IsConsistent,
    IReadOnlyList<MetricViewConsistencyDiagnostic> Diagnostics,
    bool CallerHasRowReadEquivalent = false);

/// <summary>
/// Fully resolved, governance-checked plan for executing a semantic layer query across one or more models.
/// </summary>
public sealed record SemanticQueryPlan(
    DbtSemanticModel AnchorModel,
    IReadOnlyList<DbtSemanticModel> InvolvedModels,
    IReadOnlyDictionary<string, TableMetadata> ResolvedTables,
    IReadOnlyList<SemanticModelJoin> Joins,
    IReadOnlyList<DbtMetric> RequestedMetrics,
    IReadOnlyDictionary<string, DbtMetric> AllMetrics,
    IReadOnlyDictionary<string, ResolvedSemanticMeasure> RequiredMeasures,
    IReadOnlyDictionary<string, string> DimensionToModel,
    IReadOnlyList<string> GroupByDimensions,
    string? TimeGranularity,
    TableFilterClause? Where,
    IReadOnlyList<TableOrderBy>? OrderBy,
    int? Limit,
    int? MinGroupSizeOverride,
    SmallGroupStrategy? SmallGroupStrategyOverride,
    IReadOnlyDictionary<string, TableAccessDecision> TableDecisions,
    bool HasMetricScopedConsent,
    string ManifestVersion,
    IReadOnlyDictionary<string, object?>? Parameters = null)
{
    /// <summary>
    /// Pre-resolved minimum group size shared across sub-plans (for example multi-fact merges) so every branch enforces the same threshold.
    /// </summary>
    internal EffectiveMinGroupSize? ResolvedMinGroupSize { get; init; }

    /// <summary>
    /// Optional explicit backend requested by caller/tests (<c>sql_engine</c>, <c>databricks_metric_view</c>, or null/auto).
    /// </summary>
    public string? PreferredBackend { get; init; }

    /// <summary>
    /// Maps each required measure alias to the originating dbt metric (important for dbt 1.12 measure-less simple metrics).
    /// </summary>
    internal IReadOnlyDictionary<string, DbtMetric>? MeasureToSourceMetric { get; init; }

    /// <summary>
    /// Declared acceleration metric view candidates for <see cref="AnchorModel"/> and <see cref="RequestedMetrics"/>.
    /// </summary>
    internal IReadOnlyList<MetricViewCandidate>? MetricViewCandidates { get; init; }

    /// <summary>
    /// Selected acceleration metric view for the active plan (used for cache keying and audit attribution).
    /// </summary>
    internal MetricViewCandidate? SelectedMetricView { get; init; }

    /// <summary>
    /// Full catalog metric list for the anchor model (used to verify consistency across all view measures).
    /// </summary>
    internal IReadOnlyList<DbtMetric>? ModelCatalogMetrics { get; init; }
}

/// <summary>
/// Raw measure-level execution result produced by an <see cref="ISemanticQueryBackend"/> before metric enrichment.
/// </summary>
public sealed record SemanticBackendResult(
    IReadOnlyList<AggregationGroupRow> Groups,
    AggregationGroupRow? Totals,
    AggregationMetadata Metadata,
    string BackendName,
    string EnforcementMode);

/// <summary>
/// Metadata emitted on WebSQL responses when a query executes against the semantic layer.
/// </summary>
public sealed record SemanticExecutionMetadata(
    bool Certified,
    string Backend,
    string Enforcement,
    IReadOnlyList<string> UncertifiedColumns,
    bool Suppressed,
    int SuppressedGroupsCount,
    int MinimumGroupSize,
    string ManifestVersion);

/// <summary>
/// Pluggable execution backend for semantic layer queries (SQL engine, Databricks metric views, or future delegated BI models).
/// </summary>
public interface ISemanticQueryBackend
{
    string BackendName { get; }
    string EnforcementMode { get; }

    /// <summary>Higher priority backends are preferred when multiple backends can handle the same plan.</summary>
    int Priority { get; }

    bool CanHandle(SemanticQueryPlan plan);

    Task<SemanticBackendResult> ExecuteAsync(
        ClaimsPrincipal principal,
        TenantId tenantId,
        SemanticQueryPlan plan,
        CancellationToken ct = default);
}
