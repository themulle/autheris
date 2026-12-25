namespace Autheris.Modules.Lakehouse.Models;

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

/// <summary>
/// Root Apache Iceberg table metadata parsed from v2.metadata.json.
/// </summary>
public sealed record IcebergTableMetadata(
    [property: JsonPropertyName("table-uuid")] string TableUuid,
    [property: JsonPropertyName("format-version")] int FormatVersion,
    [property: JsonPropertyName("location")] string Location,
    [property: JsonPropertyName("last-sequence-number")] long LastSequenceNumber,
    [property: JsonPropertyName("last-updated-ms")] long LastUpdatedMs,
    [property: JsonPropertyName("current-snapshot-id")] long CurrentSnapshotId,
    [property: JsonPropertyName("current-schema")] IcebergSchema CurrentSchema,
    [property: JsonPropertyName("partition-spec")] IcebergPartitionSpec PartitionSpec,
    [property: JsonPropertyName("snapshots")] IReadOnlyList<IcebergSnapshot> Snapshots
);

/// <summary>
/// Represents an Apache Iceberg schema definition.
/// </summary>
public sealed record IcebergSchema(
    [property: JsonPropertyName("schema-id")] int SchemaId,
    [property: JsonPropertyName("fields")] IReadOnlyList<IcebergField> Fields
);

/// <summary>
/// Field within an Apache Iceberg schema.
/// </summary>
public sealed record IcebergField(
    int Id,
    string Name,
    string Type,
    bool Required = false
);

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
    string Name,
    string Transform // e.g. "identity", "day", "month", "bucket"
);

/// <summary>
/// Snapshot entry in the Iceberg table history.
/// </summary>
public sealed record IcebergSnapshot(
    [property: JsonPropertyName("snapshot-id")] long SnapshotId,
    [property: JsonPropertyName("timestamp-ms")] long TimestampMs,
    [property: JsonPropertyName("manifest-list")] string ManifestListLocation,
    IReadOnlyDictionary<string, string>? Summary = null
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
