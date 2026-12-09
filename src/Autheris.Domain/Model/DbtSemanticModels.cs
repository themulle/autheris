namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;

/// <summary>
/// Structured semantics for a dataset column (e.g. from dbt meta, schema annotations, or business glossaries).
/// </summary>
public sealed record ColumnSemantics(
    string? Role = null,        // e.g. "measure", "dimension", "time_dimension", "entity"
    string? Unit = null,        // e.g. "EUR", "USD", "ms", "count", "pct"
    string? BusinessName = null,
    IReadOnlyDictionary<string, string>? RawMeta = null
);

/// <summary>
/// Aggregation parameters for dbt 1.12 simple metrics defined directly on a semantic model without a separate measure.
/// </summary>
public sealed record DbtMetricAggregationParams(
    string SemanticModel,
    string Aggregation, // "sum", "count", "avg", "min", "max", "count_distinct"
    string? Expr = null,
    string? AggTimeDimension = null,
    bool JoinToTimespine = false,
    string? NonAdditiveDimension = null,
    IReadOnlyDictionary<string, string>? AggParams = null
);

/// <summary>
/// Input metric reference for dbt 1.12 ratio (<c>numerator</c>/<c>denominator</c>) and derived (<c>type_params.metrics</c>) metrics.
/// </summary>
public sealed record DbtMetricInput(
    string Name,
    string? Alias = null,
    string? Filter = null,
    string? OffsetWindow = null,
    string? OffsetToGrain = null
)
{
    public string EffectiveAlias => !string.IsNullOrWhiteSpace(Alias) ? Alias!.Trim() : Name;
}

/// <summary>
/// Structured numeric/currency/percentage display format matching Databricks metric views and dbt semantic <c>meta.format</c>.
/// </summary>
public sealed record DbtMetricFormat(
    string Type,
    string? CurrencyCode = null,
    int? DecimalPlaces = null,
    string? Abbreviation = null
);

/// <summary>
/// Structured diagnostic recorded when ingesting a dbt semantic manifest (invalid metadata, owner, visibility, or constraints).
/// </summary>
public sealed record SemanticImportDiagnostic(
    string Code,
    string Message,
    string? ModelName = null,
    string? MemberName = null,
    string Severity = "warning"
);

/// <summary>
/// Saved query example declared in dbt semantic manifest (<c>saved_queries</c>).
/// </summary>
public sealed record DbtSavedQuery(
    string Name,
    string? Label = null,
    string? Description = null,
    IReadOnlyList<string>? Metrics = null,
    IReadOnlyList<string>? GroupBy = null
);

/// <summary>
/// Metric representation from dbt Semantic Layer (semantic_manifest.json).
/// </summary>
public sealed record DbtMetric(
    string Name,
    string Type, // "simple", "derived", "cumulative", "ratio"
    string? Description,
    string? Label,
    string? Filter,
    string? TypeParams,
    IReadOnlyList<string> Dimensions,
    IReadOnlyList<string> Measures,
    IReadOnlyDictionary<string, string> Meta,
    string? Unit = null,
    string? Format = null,
    int? MinGroupSize = null,
    IReadOnlyList<string>? AllowedTimeGranularities = null,
    string? Version = null,
    DbtMetricAggregationParams? AggregationParams = null,
    DbtMetricInput? Numerator = null,
    DbtMetricInput? Denominator = null,
    IReadOnlyList<DbtMetricInput>? InputMetrics = null,
    string? CumulativeWindow = null,
    string? CumulativeGrainToDate = null,
    string? ShortLabel = null,
    IReadOnlyList<string>? Group = null,
    DbtMetricFormat? StructuredFormat = null,
    IReadOnlyList<string>? Synonyms = null,
    string? FilterText = null
);

/// <summary>
/// The searchable texts of one semantic metric (#1753): name, label, short label, synonyms, description and group path.
/// </summary>
public sealed record SemanticMetricSearchText(
    string Name,
    string? Label,
    string? ShortLabel,
    IReadOnlyList<string> Synonyms,
    string? Description,
    IReadOnlyList<string> Group);

/// <summary>
/// Measure representation from dbt Semantic Layer.
/// </summary>
public sealed record DbtMeasure(
    string Name,
    string Aggregation, // "sum", "count", "avg", "min", "max", "count_distinct"
    string? Expr,
    string? Description,
    string? Unit = null,
    int? MinGroupSize = null,
    string? AggTimeDimension = null,
    string? Label = null,
    IReadOnlyList<string>? Group = null,
    DbtMetricFormat? StructuredFormat = null
);

/// <summary>
/// Dimension representation from dbt Semantic Layer.
/// </summary>
public sealed record DbtDimension(
    string Name,
    string Type, // "categorical", "time"
    string? Description,
    bool IsPartition = false,
    string? TypeParams = null,
    string? TimeGranularity = null,
    IReadOnlyList<string>? AllowedTimeGranularities = null,
    string? Expr = null,
    string? Label = null,
    IReadOnlyList<string>? Group = null,
    string? Hierarchy = null,
    int? Level = null,
    IReadOnlyList<string>? Synonyms = null
)
{
    public string ColumnExpr => !string.IsNullOrWhiteSpace(Expr) ? Expr!.Trim() : Name;
}

/// <summary>
/// Entity representation from dbt Semantic Layer.
/// </summary>
public sealed record DbtEntity(
    string Name,
    string Type, // "primary", "unique", "foreign"
    string? Role = null,
    string? Expr = null,
    string? Label = null
)
{
    public string ColumnExpr => !string.IsNullOrWhiteSpace(Expr) ? Expr!.Trim() : Name;
}

/// <summary>
/// Time spine table configuration from dbt Semantic Layer (<c>time_spines</c> or <c>time_spine_table_configurations</c>).
/// </summary>
public sealed record DbtTimeSpine(
    string NodeRelation,
    string ColumnName,
    string TimeGranularity
);

/// <summary>
/// Semantic model grouping dimensions, measures, and entities for a table.
/// </summary>
public sealed record DbtSemanticModel(
    string Name,
    string Description,
    string NodeRelation,
    IReadOnlyList<DbtEntity> Entities,
    IReadOnlyList<DbtMeasure> Measures,
    IReadOnlyList<DbtDimension> Dimensions,
    string? DefaultAggTimeDimension = null,
    IReadOnlyDictionary<string, string>? Meta = null,
    string? Label = null
);

/// <summary>
/// Structured diagnostic recorded when checking whether a declared Databricks metric view matches the dbt semantic manifest.
/// </summary>
public sealed record MetricViewConsistencyDiagnostic(
    string TableIdentifier,
    string Code,
    string Message,
    string? ModelName = null,
    string? MetricName = null
);

/// <summary>
/// Parsed dbt Semantic Manifest (semantic_manifest.json).
/// </summary>
public sealed record DbtSemanticManifest(
    IReadOnlyList<DbtSemanticModel> SemanticModels,
    IReadOnlyList<DbtMetric> Metrics,
    string Version = "1.0",
    IReadOnlyList<DbtTimeSpine>? TimeSpines = null,
    IReadOnlyList<MetricViewConsistencyDiagnostic>? MetricViewDiagnostics = null,
    IReadOnlyList<DbtSavedQuery>? SavedQueries = null,
    IReadOnlyList<SemanticImportDiagnostic>? ImportDiagnostics = null
);

