namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

public enum DiscoveryObjectKind { Table, View, Procedure, MetricView, SemanticModel }
public enum MetricViewColumnRole { Dimension, Measure }

public static class DiscoveryObjectKindExtensions
{
    public static string ToWireName(this DiscoveryObjectKind kind) => kind switch
    {
        DiscoveryObjectKind.Table => "table",
        DiscoveryObjectKind.View => "view",
        DiscoveryObjectKind.Procedure => "procedure",
        DiscoveryObjectKind.MetricView => "metric_view",
        DiscoveryObjectKind.SemanticModel => "semantic_model",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unknown DiscoveryObjectKind.")
    };

    public static string ToWireName(this MetricViewColumnRole role) => role switch
    {
        MetricViewColumnRole.Dimension => "dimension",
        MetricViewColumnRole.Measure => "measure",
        _ => throw new ArgumentOutOfRangeException(nameof(role), role, "Unknown MetricViewColumnRole.")
    };
}
public enum DiscoveryAccessState { None, Requested, Granted, Expired }
public enum DiscoveryRowScope { Full, RowRestricted }
public enum DiscoveryColumnState { NoAccess, Masked, Clear }

public sealed record DiscoveryOwner(string DisplayName, string? Email, string? Id = null, string? Kind = null);

public sealed record DiscoveryProcedureParameter(
    string Name,
    string Type,
    bool Required,
    string? Description = null);

public sealed record DiscoveryOperationArgument(
    string Name,
    string Location,
    string Type,
    string? Format,
    bool Required,
    string? Description = null);

public sealed record DiscoveryObjectOrigin(
    string Domain,
    string Schema,
    string Name);

public sealed record DiscoveryProcedureOutput(
    string Name,
    string Type,
    string? Description = null,
    string? Source = null);

public sealed record DiscoveryWriteState(
    bool CanInsert,
    bool CanUpdate,
    bool CanDelete,
    WriteRowScope? UpdateRowScope,
    IReadOnlyList<string> InsertColumns,
    IReadOnlyList<string> UpdateColumns,
    bool Requestable)
{
    public static readonly DiscoveryWriteState None = new(
        CanInsert: false,
        CanUpdate: false,
        CanDelete: false,
        UpdateRowScope: null,
        InsertColumns: [],
        UpdateColumns: [],
        Requestable: false);
}

public sealed record DiscoveryColumnClassification(string Code, string DisplayName);

/// <summary>A linked document returned with a discovery object; <paramref name="Trust"/> is <c>official</c> or <c>untrusted</c>.</summary>
public sealed record DiscoveryDocumentRef(
    string AppId, string Category, string DocId, string Title, string? Summary, bool Official, string Trust, DateTimeOffset UpdatedAt);

/// <summary>An application linked to a discovery object ("program based on this data").</summary>
public sealed record DiscoveryApplicationRef(string AppId, string? Name, int DocumentCount);

public sealed record DiscoveryColumn(
    string Name,
    string? DisplayName,
    string DataType,
    string? Description,
    bool Pii,
    bool ClearAccessRequiresSeparateApproval,
    DiscoveryColumnState State,
    DiscoveryColumnStatistics? Statistics,
    bool ClearInSomeRows = false,
    bool WriteProtected = false,
    IReadOnlyList<DiscoveryColumnClassification>? Classifications = null,
    IReadOnlyList<string>? ClearRequestable = null,
    string? LongDescription = null,
    MetricViewColumnRole? Role = null)
{
    public IReadOnlyList<DiscoveryColumnClassification> Classifications { get; init; } = Classifications ?? [];
    public IReadOnlyList<string> ClearRequestable { get; init; } = ClearRequestable ?? [];

    /// <summary>Documents linked to this column that the caller may see (at most 5, newest first).</summary>
    public IReadOnlyList<DiscoveryDocumentRef> Documents { get; init; } = [];
}

public sealed record DiscoveryObject(
    DiscoveryObjectKind Kind,
    string Domain,
    string Schema,
    string Name,
    string? DisplayName,
    string? Description,
    string Sensitivity,
    IReadOnlyList<string> Tags,
    IReadOnlyList<DiscoveryOwner> Owners,
    DiscoveryAccessState Access,
    DiscoveryRowScope? RowScope,
    IReadOnlyList<DiscoveryColumn> Columns,
    DiscoveryTableStatistics? Statistics,
    bool SamplesAvailable,
    bool IsHidden,
    DiscoveryWriteState? Write = null,
    DiscoveryQueryShape? QueryShape = null)
{
    /// <summary>Internal shaping input: names of Masked columns whose catalog text was withheld; never part of a client contract.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlySet<string> HiddenTextColumns { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>Glossary terms, granularity and copies for this caller; read by search and describe_dataset only.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public DiscoveryGlossary? Glossary { get; init; }

    /// <summary>Documents linked to this object that the caller may see (at most 10, newest first).</summary>
    public IReadOnlyList<DiscoveryDocumentRef> Documents { get; init; } = [];

    /// <summary>Applications linked to this object that the caller may see.</summary>
    public IReadOnlyList<DiscoveryApplicationRef> Applications { get; init; } = [];

    /// <summary>True when more documents were linked than the output cap allows.</summary>
    public bool DocumentsTruncated { get; init; }

    /// <summary>Number of visible documents linked to this object before the output cap.</summary>
    public int DocumentCount { get; init; }

    /// <summary>Sanitized dbt source-level description shared by tables of the source.</summary>
    public string? SourceDescription { get; init; }

    /// <summary>Sanitized, bounded non-governance dbt source-level metadata.</summary>
    public IReadOnlyDictionary<string, string>? SourceMeta { get; init; }

    /// <summary>Declared input parameters of a procedure catalog object; null for non-procedures.</summary>
    public IReadOnlyList<DiscoveryProcedureParameter>? Parameters { get; init; }

    /// <summary>Declared operation arguments (path placeholders and GET query parameters) for declarative HTTP tables; null otherwise.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<DiscoveryOperationArgument>? OperationArguments { get; init; }

    /// <summary>Declared output columns of a procedure catalog object; null for non-procedures.</summary>
    public IReadOnlyList<DiscoveryProcedureOutput>? Outputs { get; init; }

    /// <summary>Physical origin (domain, schema, object name) for a procedure or single-origin view product; null otherwise.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public DiscoveryObjectOrigin? Origin { get; init; }

    /// <summary>Distinct physical origins for a view product; null otherwise.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<DiscoveryObjectOrigin>? Origins { get; init; }

    /// <summary>Physical table references declared by a procedure product; null otherwise.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? ReferencedTables { get; init; }

    /// <summary>Exact identifier that WebSQL <c>CALL</c> resolves for a procedure object; null for every other object kind. <see cref="DisplayName"/> is a label only.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? CallName { get; init; }

    /// <summary>Semantic layer backend, row-rule enforcement, metrics, and dimensions for semantic objects and metric views.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public DiscoverySemanticInfo? Semantic { get; init; }

    /// <summary>Catalog warnings applicable to querying this object (e.g. unpaged HTTP endpoints reading only one upstream page); null when none.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? Warnings { get; init; }
}

/// <summary>
/// Semantic layer metadata surfaced in discovery and MCP <c>describe_dataset</c>: backend kind, row-rule enforcement,
/// metrics, and dimensions (with description, unit, and allowed time granularities).
/// </summary>
/// <summary>
/// Semantic cube metadata attached to a semantic model or metric view across catalog, discovery, and MCP responses.
/// On list endpoints, callers may project a compact summary containing <see cref="Counts"/> with detailed arrays omitted.
/// </summary>
public sealed record DiscoverySemanticInfo(
    string Backend,
    string Enforcement,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<DiscoverySemanticMetric>? Metrics = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<DiscoverySemanticDimension>? Dimensions = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PrimaryEntity = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DefaultTimeDimension = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? BaseObjects = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DiscoverySemanticCounts? Counts = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<DiscoverySemanticHierarchy>? Hierarchies = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<DiscoverySemanticFact>? Facts = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<DiscoverySemanticEntity>? Entities = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<DiscoverySemanticExample>? Examples = null);

public sealed record DiscoverySemanticCounts(
    int Metrics,
    int Dimensions,
    int Facts);

public sealed record DiscoverySemanticFormat(
    string Type,
    string? CurrencyCode = null,
    int? DecimalPlaces = null,
    string? Abbreviation = null);

public sealed record DiscoverySemanticMetricInput(
    string Metric,
    string? Role = null,
    string? Alias = null,
    string? OffsetWindow = null,
    string? OffsetGrain = null);

public sealed record DiscoverySemanticHierarchy(
    string Name,
    string? Label = null,
    IReadOnlyList<string>? Levels = null);

public sealed record DiscoverySemanticFact(
    string Name,
    string? Label = null,
    string? Aggregation = null,
    string? Column = null,
    string? Unit = null,
    DiscoverySemanticFormat? Format = null,
    IReadOnlyList<string>? Group = null);

public sealed record DiscoverySemanticEntity(
    string Name,
    string? Label = null,
    string Kind = "primary");

public sealed record DiscoverySemanticExample(
    string Name,
    string? Label = null,
    string? Description = null,
    IReadOnlyList<string>? Metrics = null,
    IReadOnlyList<string>? GroupBy = null);

public sealed record DiscoverySemanticMetric(
    string Name,
    string Type,
    string? Description,
    string? Unit,
    IReadOnlyList<string>? AllowedTimeGranularities = null,
    string? Label = null,
    string? ShortLabel = null,
    string? Kind = null,
    IReadOnlyList<string>? Group = null,
    DiscoverySemanticFormat? Format = null,
    string? Aggregation = null,
    string? Fact = null,
    IReadOnlyList<DiscoverySemanticMetricInput>? Inputs = null,
    string? Expression = null,
    string? FilterText = null,
    IReadOnlyList<string>? Dimensions = null,
    IReadOnlyList<string>? Granularities = null,
    IReadOnlyList<string>? Synonyms = null);

public sealed record DiscoverySemanticDimension(
    string Name,
    string Type,
    string? Description,
    string? TimeGranularity = null,
    IReadOnlyList<string>? AllowedTimeGranularities = null,
    string? Label = null,
    string? Kind = null,
    IReadOnlyList<string>? Group = null,
    string? Granularity = null,
    IReadOnlyList<string>? Granularities = null,
    string? Hierarchy = null,
    int? Level = null,
    IReadOnlyList<string>? Synonyms = null);

/// <summary>
/// Issues #805/#807: the declared primary key (key order with directions), the declared indexes and the required filter columns of a
/// discovery object as this caller may see them. A key or an index is present only when every one of its columns is listed with state
/// <see cref="DiscoveryColumnState.Clear"/>; a required filter column only when it is listed with access, a group only when every
/// member is (never a partial key or group). Index names are never part of it.
/// </summary>
public sealed record DiscoveryQueryShape(
    IReadOnlyList<string> PrimaryKeyColumns,
    IReadOnlyList<KeyColumnDirection> PrimaryKeyDirections,
    IReadOnlyList<DatasetIndexInfo> Indexes,
    IReadOnlyList<string> RequiredFilterColumns,
    IReadOnlyList<IReadOnlyList<string>> RequiredFilterColumnGroups)
{
    /// <summary>Nothing visible: the fail-closed shape.</summary>
    public static DiscoveryQueryShape Empty { get; } = new([], [], [], [], []);
}

public sealed record DiscoveryTableStatistics(
    long? ApproxRowCount,
    long? SizeBytes,
    DateTimeOffset? LastUpdatedAt,
    IReadOnlyList<string>? PartitionColumns,
    DateTimeOffset UploadedAt);

public sealed record DiscoveryColumnStatistics(
    bool? Nullable,
    double? NullRatio,
    long? ApproxDistinctCount,
    int? MinLength,
    int? MaxLength,
    string? MinValue,
    string? MaxValue,
    IReadOnlyList<string>? TopValues);

public enum ArtifactProvenance
{
    Unknown = 0,
    Import = 1,
    Upload = 2
}

public static class ArtifactProvenanceExtensions
{
    /// <summary>Exact read of a stored provenance (ordinal; the persisted vocabulary); any other text is <see cref="ArtifactProvenance.Unknown"/>.</summary>
    public static ArtifactProvenance Parse(string? raw)
    {
        return raw switch
        {
            "IMPORT" => ArtifactProvenance.Import,
            "UPLOAD" => ArtifactProvenance.Upload,
            _ => ArtifactProvenance.Unknown
        };
    }

    public static string ToDbString(this ArtifactProvenance provenance) => provenance switch
    {
        ArtifactProvenance.Import => "IMPORT",
        ArtifactProvenance.Upload => "UPLOAD",
        _ => "UNKNOWN"
    };
}

public sealed record DiscoveryArtifacts(
    Guid TableId,
    string? SamplesJson,
    string? StatisticsJson,
    string ContentSha256,
    string UploadedBy,
    DateTimeOffset UploadedAt,
    int SchemaVersion = 1,
    ArtifactProvenance Provenance = ArtifactProvenance.Unknown);
