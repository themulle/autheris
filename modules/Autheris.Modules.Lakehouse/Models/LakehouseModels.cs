namespace Autheris.Modules.Lakehouse.Models;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// Root Apache Iceberg table metadata parsed from v2.metadata.json. It is written as the table metadata of the Iceberg specification: lists of
/// schemas, partition specs and sort orders with the id of the current one. Only the current schema and spec are kept.
/// </summary>
public sealed record IcebergTableMetadata(
    [property: JsonPropertyName("table-uuid")] string TableUuid,
    [property: JsonPropertyName("format-version")] int FormatVersion,
    [property: JsonPropertyName("location")] string Location,
    [property: JsonPropertyName("last-sequence-number")] long LastSequenceNumber,
    [property: JsonPropertyName("last-updated-ms")] long LastUpdatedMs,
    [property: JsonPropertyName("current-snapshot-id")] long CurrentSnapshotId,
    [property: JsonIgnore] IcebergSchema CurrentSchema,
    [property: JsonIgnore] IcebergPartitionSpec PartitionSpec,
    [property: JsonPropertyName("snapshots")] IReadOnlyList<IcebergSnapshot> Snapshots
)
{
    // Partition field ids start at 1000, so a table without partition fields reports 999.
    private const int UnpartitionedLastFieldId = 999;

    [JsonPropertyName("last-column-id")]
    public int LastColumnId { get; init; }

    [JsonPropertyName("schemas")]
    public IReadOnlyList<IcebergSchema> Schemas => [CurrentSchema];

    [JsonPropertyName("current-schema-id")]
    public int CurrentSchemaId => CurrentSchema.SchemaId;

    [JsonPropertyName("partition-specs")]
    public IReadOnlyList<IcebergPartitionSpec> PartitionSpecs => [PartitionSpec];

    [JsonPropertyName("default-spec-id")]
    public int DefaultSpecId => PartitionSpec.SpecId;

    [JsonPropertyName("last-partition-id")]
    public int LastPartitionId => PartitionSpec.Fields.Select(static f => f.FieldId).DefaultIfEmpty(UnpartitionedLastFieldId).Max();

    /// <summary>The unsorted order (id 0) of the specification; the sort order of the table is not evaluated.</summary>
    [JsonPropertyName("sort-orders")]
    public IReadOnlyList<IcebergSortOrder> SortOrders => [new IcebergSortOrder(0, [])];

    [JsonPropertyName("default-sort-order-id")]
    public int DefaultSortOrderId => 0;
}

/// <summary>A sort order of an Apache Iceberg table.</summary>
public sealed record IcebergSortOrder(
    [property: JsonPropertyName("order-id")] int OrderId,
    [property: JsonPropertyName("fields")] IReadOnlyList<string> Fields);

/// <summary>
/// Represents an Apache Iceberg schema definition.
/// </summary>
public sealed record IcebergSchema(
    [property: JsonPropertyName("schema-id")] int SchemaId,
    [property: JsonPropertyName("fields")] IReadOnlyList<IcebergField> Fields
)
{
    [JsonPropertyName("type")]
    public string Type => "struct";
}

/// <summary>
/// Field within an Apache Iceberg schema.
/// </summary>
public sealed record IcebergField(
    [property: JsonPropertyName("id")] int Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonIgnore] string Type,
    [property: JsonPropertyName("required")] bool Required = false
)
{
    /// <summary>The definition of a struct, list or map as the metadata file states it; null for a primitive type.</summary>
    [JsonIgnore]
    public JsonElement? NestedType { get; init; }

    [JsonPropertyName("type")]
    public object TypeDefinition => NestedType is { } nested ? nested : Type;
}

/// <summary>
/// Partition specification for an Apache Iceberg table.
/// </summary>
public sealed record IcebergPartitionSpec(
    [property: JsonPropertyName("spec-id")] int SpecId,
    [property: JsonPropertyName("fields")] IReadOnlyList<IcebergPartitionField> Fields
);

/// <summary>
/// Individual partition field definition.
/// </summary>
public sealed record IcebergPartitionField(
    [property: JsonPropertyName("source-id")] int SourceId,
    [property: JsonPropertyName("field-id")] int FieldId,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("transform")] string Transform // e.g. "identity", "day", "month", "bucket"
);

/// <summary>
/// Snapshot entry in the Iceberg table history.
/// </summary>
public sealed record IcebergSnapshot(
    [property: JsonPropertyName("snapshot-id")] long SnapshotId,
    [property: JsonPropertyName("timestamp-ms")] long TimestampMs,
    [property: JsonPropertyName("manifest-list")] string ManifestListLocation,
    [property: JsonPropertyName("summary")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyDictionary<string, string>? Summary = null
);

/// <summary>
/// Represents a Parquet data file referenced in an Iceberg manifest.
/// </summary>
public sealed record IcebergDataFile(
    string FilePath,
    string FileFormat,
    IReadOnlyDictionary<string, string> PartitionValues,
    long RecordCount,
    long FileSizeBytes,
    IReadOnlyDictionary<string, string>? LowerBounds = null,
    IReadOnlyDictionary<string, string>? UpperBounds = null
);

/// <summary>
/// Scan request executed against an Iceberg Lakehouse table.
/// </summary>
public sealed record LakehouseScanRequest(
    string TableName,
    IReadOnlyList<string> SelectedColumns,
    IReadOnlyDictionary<string, string> FilterPredicates,
    int Limit = 1000
);

/// <summary>
/// Execution metrics and result rows from a Lakehouse query.
/// </summary>
public sealed record LakehouseScanResult(
    string TableName,
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows,
    int TotalScannedFiles,
    int TotalPrunedFiles,
    double PruningEfficiencyPercent,
    TimeSpan ExecutionDuration
);
