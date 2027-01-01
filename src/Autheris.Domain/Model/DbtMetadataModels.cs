namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using Autheris.Domain.Common;

public sealed record DbtColumnDefinition(
    string Name,
    string? DataType,
    string? Description,
    IReadOnlyList<string> Tags,
    IReadOnlyDictionary<string, string> Meta
);

/// <summary>
/// Primary key and unique constraints a dbt model declares (model or column <c>constraints</c>, <c>unique</c> tests). The size caps are
/// applied while parsing; <see cref="Invalid"/> marks a declaration that must be dropped as a whole.
/// </summary>
public sealed record DbtDeclaredKeys(
    IReadOnlyList<string>? PrimaryKey,
    IReadOnlyList<IReadOnlyList<string>> UniqueConstraints,
    bool Invalid,
    IReadOnlyList<KeyColumnDirection>? PrimaryKeyDirections = null,
    IReadOnlyList<IReadOnlyList<KeyColumnDirection>?>? UniqueDirections = null,
    IReadOnlyList<TableIndexDefinition>? DeclaredIndexes = null,
    string? InvalidRule = null,
    IReadOnlyList<string?>? UniqueSources = null,
    bool IsMetaIndexes = false,
    int SkippedInvalidCount = 0,
    bool HasParseWarning = false);

public sealed record DbtModelDefinition(
    string UniqueId,
    string Name,
    string Database,
    string Schema,
    string Materialization,
    string? Description,
    IReadOnlyList<string> Tags,
    IReadOnlyDictionary<string, string> Meta,
    IReadOnlyDictionary<string, DbtColumnDefinition> Columns,
    IReadOnlyList<string> DependsOnNodes,
    bool ContractEnforced = false
)
{
    /// <summary>Declared keys of the model; null when the manifest declares none.</summary>
    public DbtDeclaredKeys? DeclaredKeys { get; init; }

    /// <summary>Synthetic sample rows declared in meta (e.g. meta.synthetic_samples); null when none declared.</summary>
    public IReadOnlyList<IReadOnlyDictionary<string, object?>>? SyntheticSamples { get; init; }

    /// <summary>True when inline synthetic_samples exceeded the 64 KB cap during manifest parsing.</summary>
    public bool SyntheticSamplesSizeExceeded { get; init; }

    /// <summary>Raw <c>meta.golden_queries</c> declaration; null when the node declares none (the dataset's dbt entries are then removed).</summary>
    public DbtGoldenQueryMeta? GoldenQueries { get; init; }

    /// <summary>dbt source name declared on a source node (<c>sources[*].source_name</c>); null when absent.</summary>
    public string? SourceName { get; init; }

    /// <summary>dbt source-level description declared on a source node (<c>sources[*].source_description</c>); null when absent.</summary>
    public string? SourceDescription { get; init; }

    /// <summary>dbt source-level metadata declared on a source node (<c>sources[*].source_meta</c>, with <c>config.meta</c> fallback); null when absent.</summary>
    public IReadOnlyDictionary<string, string>? SourceMeta { get; init; }

    /// <summary>Optional previous dbt unique ids declared via <c>meta.autheris.previous_unique_ids</c> (or <c>config.meta.autheris.previous_unique_ids</c>) for explicit identity rebinding.</summary>
    public IReadOnlyList<string> PreviousUniqueIds { get; init; } = Array.Empty<string>();

    private readonly string? _physicalName;

    /// <summary>Issue #666: the physical table name (dbt alias for models, identifier for sources); defaults to <see cref="Name"/>.</summary>
    public string PhysicalName { get => _physicalName ?? Name; init => _physicalName = value; }

    public TableIdentifier ToTableIdentifier() => new(Database, Schema, PhysicalName);
}

public enum DbtProposalStatus
{
    PendingReview = 0,
    Approved = 1,
    Rejected = 2
}

public sealed record DbtMetadataProposal(
    Guid Id,
    TableIdentifier Table,
    string ColumnName,
    string SuggestedRuleType, // e.g. MASK_EMAIL, REDACT, HMAC_SHA256
    string? SuggestedSensitivity, // HIGH, MEDIUM, LOW
    string? SuggestedOwnerTeam,
    string SourceDbtTag,
    DbtProposalStatus Status,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ReviewedAt = null,
    string? ReviewedBy = null
);

public sealed record DbtRelationshipDefinition(
    string Name,
    string ParentModelOrTable,
    string ChildModelOrTable,
    IReadOnlyList<string> ParentColumns,
    IReadOnlyList<string> ChildColumns,
    string? ParentUniqueId = null,
    string? ChildUniqueId = null
);

/// <summary>
/// Result of parsing a dbt manifest: models, relation definitions (all ordered key pairs, issue #151) and parser warnings
/// (reason-coded, free of manifest free text).
/// </summary>
public sealed record DbtManifestParseResult(
    IReadOnlyList<DbtModelDefinition> Models,
    IReadOnlyList<DbtRelationshipDefinition> Relationships,
    IReadOnlyList<string> Warnings,
    IReadOnlyDictionary<string, IReadOnlyList<string>>? TestToModels = null
)
{
    public IReadOnlyDictionary<string, IReadOnlyList<string>> TestToModels { get; init; } =
        TestToModels ?? new Dictionary<string, IReadOnlyList<string>>();

    /// <summary>Total number of candidate relations dropped due to the per-manifest relation or depends_on limit.</summary>
    public int SkippedRelationsTotal { get; init; }

    /// <summary>Capped sample of sanitized identifiers for relations dropped due to the per-manifest limit.</summary>
    public IReadOnlyList<string> SkippedRelations { get; init; } = Array.Empty<string>();

    /// <summary>True when more relations were dropped than <see cref="SkippedRelations"/> lists.</summary>
    public bool SkippedRelationsTruncated { get; init; }
}

public sealed record DbtSuppressedRelaxation(
    TableIdentifier Table,
    string Field,
    string Reason
);

public sealed record DbtRemovedColumnMetaKey(
    TableIdentifier Table,
    string ColumnName,
    string Key
);

public sealed record DbtRemovedColumnClassification(
    TableIdentifier Table,
    string ColumnName,
    string Code,
    string Source
);

public sealed record DbtSyncResult(
    bool Success,
    int ParsedModelsCount,
    int GeneratedProposalsCount,
    int UpdatedLineageNodesCount,
    IReadOnlyList<string> Warnings,
    string? ErrorMessage = null,
    int ImportedRelationsCount = 0,
    IReadOnlyList<string>? RejectedModels = null,
    IReadOnlyList<DbtSuppressedRelaxation>? SuppressedRelaxations = null
)
{
    public IReadOnlyList<string> RejectedModels { get; init; } = RejectedModels ?? Array.Empty<string>();
    public IReadOnlyList<DbtSuppressedRelaxation> SuppressedRelaxations { get; init; } = SuppressedRelaxations ?? Array.Empty<DbtSuppressedRelaxation>();

    /// <summary>Issue #282: qualified names of the catalog entries the sync created (in dry run: would create).</summary>
    public IReadOnlyList<string> CreatedTables { get; init; } = Array.Empty<string>();

    /// <summary>Issue #282: models and sources that were not registered, each with a fixed reason code (capped).</summary>
    public IReadOnlyList<DbtSyncSkippedItem> SkippedItems { get; init; } = Array.Empty<DbtSyncSkippedItem>();

    /// <summary>Dry run only: contract-breaking changes of the enforced models against the active catalog; null on a live sync.</summary>
    public DbtContractValidationResult? ContractValidation { get; init; }

    /// <summary>Total number of columns added to existing catalog tables (in dry run: would be added).</summary>
    public int AddedColumnsCount { get; init; }

    /// <summary>Columns added to existing catalog tables (in dry run: would be added), capped. Each is masked until somebody decides about it.</summary>
    public IReadOnlyList<DbtSyncAddedColumn> AddedColumns { get; init; } = Array.Empty<DbtSyncAddedColumn>();

    /// <summary>True when more columns were added than <see cref="AddedColumns"/> lists.</summary>
    public bool AddedColumnsTruncated { get; init; }

    /// <summary>Total number of manifest columns that existing catalog tables do not have and that were not added.</summary>
    public int SkippedColumnsCount { get; init; }

    /// <summary>Manifest columns that were not added to their existing catalog table, each with a fixed reason code, capped.</summary>
    public IReadOnlyList<DbtSyncSkippedColumn> SkippedColumns { get; init; } = Array.Empty<DbtSyncSkippedColumn>();

    /// <summary>True when more columns were not added than <see cref="SkippedColumns"/> lists.</summary>
    public bool SkippedColumnsTruncated { get; init; }

    /// <summary>True when more items were skipped than <see cref="SkippedItems"/> lists.</summary>
    public bool SkippedItemsTruncated { get; init; }

    /// <summary>Column meta keys dropped from stored column metadata because they are absent from the manifest (in dry run: would remove).</summary>
    public IReadOnlyList<DbtRemovedColumnMetaKey> RemovedColumnMetaKeys { get; init; } = Array.Empty<DbtRemovedColumnMetaKey>();

    /// <summary>INGESTION-sourced column classification codes removed because the mapped manifest meta no longer yields them (in dry run: would remove).</summary>
    public IReadOnlyList<DbtRemovedColumnClassification> RemovedColumnClassifications { get; init; } = Array.Empty<DbtRemovedColumnClassification>();

    /// <summary>Columns whose ingestion write was skipped because a manual or proposal classification of the column takes precedence (in dry run: would skip).</summary>
    public int SkippedByPrecedenceCount { get; init; }

    /// <summary>Total number of existing catalog entries whose <c>dbt_unique_id</c> was rebound (in dry run: would be rebound).</summary>
    public int ReboundCount { get; init; }

    /// <summary>Catalog entries whose <c>dbt_unique_id</c> was rebound (in dry run: would be rebound), capped.</summary>
    public IReadOnlyList<DbtSyncReboundItem> Rebound { get; init; } = Array.Empty<DbtSyncReboundItem>();

    /// <summary>True when more entries were rebound than <see cref="Rebound"/> lists.</summary>
    public bool ReboundTruncated { get; init; }

    /// <summary>Total number of existing catalog entries whose dbt-assigned display name followed the renamed node (in dry run: would follow).</summary>
    public int RenamedCount { get; init; }

    /// <summary>Catalog entries whose display name followed the manifest (in dry run: would follow), capped.</summary>
    public IReadOnlyList<DbtSyncRenamedItem> Renamed { get; init; } = Array.Empty<DbtSyncRenamedItem>();

    /// <summary>True when more entries were renamed than <see cref="Renamed"/> lists.</summary>
    public bool RenamedTruncated { get; init; }

    /// <summary>Total number of active catalog entries of a dbt package in the artifact whose node no longer occurs in it; they are left unchanged.</summary>
    public int OrphanedCount { get; init; }

    /// <summary>Active catalog entries whose dbt node left the manifest, capped. The sync reports them and never changes them.</summary>
    public IReadOnlyList<DbtSyncOrphanedItem> Orphaned { get; init; } = Array.Empty<DbtSyncOrphanedItem>();

    /// <summary>True when more entries are orphaned than <see cref="Orphaned"/> lists.</summary>
    public bool OrphanedTruncated { get; init; }

    /// <summary>Total number of orphaned entries deactivated on request (<c>deactivateOrphaned=true</c>; in dry run: would be deactivated).</summary>
    public int DeactivatedCount { get; init; }

    /// <summary>Orphaned entries deactivated on request (in dry run: would be deactivated), capped.</summary>
    public IReadOnlyList<DbtSyncOrphanedItem> Deactivated { get; init; } = Array.Empty<DbtSyncOrphanedItem>();

    /// <summary>True when more entries were deactivated than <see cref="Deactivated"/> lists.</summary>
    public bool DeactivatedTruncated { get; init; }

    /// <summary>Decompressed manifest size in bytes observed during a dry-run sync.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public long? ManifestBytes { get; init; }

    /// <summary>Raw wire bytes received during a dry-run sync (equals <see cref="ManifestBytes"/> when uncompressed).</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public long? WireBytes { get; init; }

    /// <summary>Configured maximum allowed manifest size in bytes (<c>Gateway:Dbt:MaxManifestBytes</c>) reported on dry-run.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public long? MaxManifestBytes { get; init; }

    /// <summary>Total number of candidate relations dropped due to the per-manifest relation or depends_on limit.</summary>
    public int SkippedRelationsTotal { get; init; }

    /// <summary>Total number of vanished dbt-owned relations removed for models in the manifest (in dry run: would remove).</summary>
    public int RemovedRelationsCount { get; init; }

    /// <summary>Capped sample of sanitized identifiers for relations dropped due to the per-manifest relation or depends_on limit.</summary>
    public IReadOnlyList<string> SkippedRelations { get; init; } = Array.Empty<string>();

    /// <summary>True when more relations were dropped than <see cref="SkippedRelations"/> lists.</summary>
    public bool SkippedRelationsTruncated { get; init; }

    /// <summary>Configured maximum relations per manifest (<c>Gateway:Dbt:MaxRelationsPerManifest</c>) reported on dry-run.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public int? MaxRelationsPerManifest { get; init; }

    /// <summary>Configured maximum pending depends_on entries per manifest (<c>Gateway:Dbt:MaxPendingDependsOn</c>) reported on dry-run.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public int? MaxPendingDependsOn { get; init; }

    private readonly int? _deprecationWarningsCount;

    /// <summary>Deprecation warnings emitted for explicitly opted-in legacy protection prefixes during sync (capped).</summary>
    public IReadOnlyList<string> DeprecationWarnings { get; init; } = Array.Empty<string>();

    /// <summary>Total number of deprecation warnings emitted during sync.</summary>
    public int DeprecationWarningsCount
    {
        get => _deprecationWarningsCount ?? DeprecationWarnings.Count;
        init => _deprecationWarningsCount = value;
    }

    /// <summary>True when more deprecation warnings occurred than <see cref="DeprecationWarnings"/> lists.</summary>
    public bool DeprecationWarningsTruncated { get; init; }
}

/// <summary>Issue #282: a manifest item that was not registered; <paramref name="Reason"/> is one of <see cref="DbtSyncSkipReasons"/>.</summary>
public sealed record DbtSyncSkippedItem(string Name, string Kind, string Reason);

/// <summary>A column the sync added to an existing catalog table (in dry run: would add). It is masked until somebody decides about it.</summary>
public sealed record DbtSyncAddedColumn(string Table, string Column, string DataType);

/// <summary>A column of the manifest that an existing catalog table does not have and that was not added, with a fixed reason code.</summary>
public sealed record DbtSyncSkippedColumn(string Table, string Column, string Reason);

/// <summary>A column a governance import released: nobody had decided about it, and the import removed its mask (in dry run: would remove).</summary>
public sealed record DbtReleasedColumn(string Table, string Column);

/// <summary>A column a governance import protects although the catalog table does not have it, with a code of <see cref="DbtUnknownColumnCodes"/>.</summary>
public sealed record DbtUnknownColumn(string Table, string Column, string Code);

/// <summary>Fixed codes for <see cref="DbtUnknownColumn.Code"/>.</summary>
public static class DbtUnknownColumnCodes
{
    /// <summary>The source has the column: the next manifest sync that declares it adds it. A dry run accepts it, an import does not.</summary>
    public const string AwaitsSync = "COLUMN_AWAITS_SYNC";

    /// <summary>Neither the catalog nor the source has the column.</summary>
    public const string Unknown = "COLUMN_UNKNOWN";

    /// <summary>The catalog does not have the column and the source could not be asked.</summary>
    public const string Unverified = "COLUMN_UNVERIFIED";

    /// <summary>
    /// The catalog does not have the column and gets none: the source protects the table itself (refused), or Autheris has granted the table in
    /// Unity Catalog and the entry declares no protection (ignored).
    /// </summary>
    public const string NotSynced = "COLUMN_NOT_SYNCED";

    /// <summary>The import registered the column together with its declared protection, because a Unity Catalog grant of Autheris shows it (in dry run: would register).</summary>
    public const string Registered = "COLUMN_REGISTERED";
}

/// <summary>Catalog entry whose recorded <c>dbt_unique_id</c> was rebound to a renamed dbt model or source (in dry run: would be rebound).</summary>
public sealed record DbtSyncReboundItem(string Table, string PreviousUniqueId, string NewUniqueId, string Mode);

/// <summary>Catalog entry whose dbt-assigned display name followed the renamed dbt node (in dry run: would follow).</summary>
public sealed record DbtSyncRenamedItem(string Table, string PreviousDisplayName, string NewDisplayName);

/// <summary>Active catalog entry of a dbt package in the artifact whose node no longer occurs in it; <paramref name="DbtUniqueId"/> is null for an entry whose id was cleared.</summary>
public sealed record DbtSyncOrphanedItem(string Table, string? DbtUniqueId);

/// <summary>Fixed mode codes for <see cref="DbtSyncReboundItem.Mode"/>.</summary>
public static class DbtSyncRebindModes
{
    public const string Explicit = "EXPLICIT";
    public const string Orphaned = "ORPHANED";
}

/// <summary>Issue #282: fixed reason codes (no manifest free text).</summary>
public static class DbtSyncSkipReasons
{
    public const string NoDataSourceMapping = "NO_DATA_SOURCE_MAPPING";
    public const string DataSourceNotSql = "DATA_SOURCE_NOT_SQL";
    public const string InvalidIdentifier = "INVALID_IDENTIFIER";
    public const string CreationDisabled = "CREATION_DISABLED";
    public const string Ineligible = "INELIGIBLE";
    public const string Duplicate = "DUPLICATE";
    public const string CreateFailed = "CREATE_FAILED";
    public const string PhysicalNameCollision = "PHYSICAL_NAME_COLLISION";

    /// <summary>Column: the source of the table answered that it has no such column.</summary>
    public const string ColumnNotInSource = "COLUMN_NOT_IN_SOURCE";

    /// <summary>Column: the source could not be reached, so nobody knows whether it has the column.</summary>
    public const string SourceUnavailable = "SOURCE_UNAVAILABLE";

    /// <summary>Column: the source refused the question (no such table, no permission).</summary>
    public const string SourceRefused = "SOURCE_REFUSED";

    /// <summary>Column: the declared data type is longer than the catalog stores.</summary>
    public const string InvalidDataType = "INVALID_DATA_TYPE";

    /// <summary>Column: the table or the run would exceed the number of columns.</summary>
    public const string ColumnLimit = "COLUMN_LIMIT";

    /// <summary>Column: the sync was asked not to add columns.</summary>
    public const string NotRequested = "NOT_REQUESTED";

    /// <summary>Column: the source did not answer in time for this table.</summary>
    public const string SourceTimeout = "SOURCE_TIMEOUT";

    /// <summary>Column: the sync has used up the statements it may ask its sources.</summary>
    public const string QuestionLimit = "QUESTION_LIMIT";

    /// <summary>Column: the source protects the table itself, so the gateway could not mask the column.</summary>
    public const string DelegatedSource = "DELEGATED_SOURCE";

    /// <summary>Column: Autheris granted the table in Unity Catalog, and the manifest declares no protection for the column that would end the grant.</summary>
    public const string UnityCatalogGrant = "UNITY_CATALOG_GRANT";
}

/// <summary>Fixed reason codes emitted when dbt tests, keys, or vanished relations are skipped or cleared (no manifest free text).</summary>
public static class DbtSyncReasonCodes
{
    public const string KeyTestDisabled = "KEY_TEST_DISABLED";
    public const string KeyTestConditionalWhere = "KEY_TEST_CONDITIONAL_WHERE";
    public const string KeyTestSeverityWarn = "KEY_TEST_SEVERITY_WARN";
    public const string KeyDefinitionCleared = "KEY_DEFINITION_CLEARED";
    public const string KeyInvalidColumns = "KEY_INVALID_COLUMNS";
    public const string KeyUnknownColumn = "KEY_UNKNOWN_COLUMN";
    public const string KeyUndecidedColumn = "KEY_UNDECIDED_COLUMN";
    public const string KeyInvalidDirection = "KEY_INVALID_DIRECTION";
    public const string KeyInvalidName = "KEY_INVALID_NAME";
    public const string KeyDuplicateIndex = "KEY_DUPLICATE_INDEX";
    public const string KeyTooManyIndexes = "KEY_TOO_MANY_INDEXES";
    public const string RelationTestDisabled = "RELATION_TEST_DISABLED";
    public const string RelationVanishedFromManifest = "VANISHED_FROM_MANIFEST";
    public const string SubtreeSizeExceeded = "SUBTREE_SIZE_EXCEEDED";
}

public sealed record DbtContractBreakingChange(
    TableIdentifier Table,
    string ColumnName,
    string ChangeType, // "DROPPED_COLUMN", "DATA_TYPE_MISMATCH"
    string? ExistingType,
    string? ProposedType,
    string Description
);

public sealed record DbtContractValidationResult(
    bool IsCompatible,
    int ValidatedModelsCount,
    IReadOnlyList<DbtContractBreakingChange> BreakingChanges,
    IReadOnlyList<string> Warnings
);

public sealed record DbtGovernanceSyncResult(
    bool Success,
    int UpdatedTablesCount,
    int UpdatedColumnsCount,
    int MaskingRulesCount,
    int VirtualFiltersCount,
    int AccessProfilesCount,
    IReadOnlyList<string> Warnings,
    string? ErrorMessage = null,
    int RemovedMaskingRulesCount = 0,
    int RelaxedMaskingRulesCount = 0,
    int CreatedDataOwnersCount = 0,
    int AssignedTableOwnersCount = 0,
    int RemovedTableOwnersCount = 0
)
{
    /// <summary>Protected columns of the payload that the catalog table does not have, each with a fixed code (capped).</summary>
    public IReadOnlyList<DbtUnknownColumn> UnknownColumns { get; init; } = Array.Empty<DbtUnknownColumn>();

    /// <summary>The columns whose mask of an undecided column the import removed (capped).</summary>
    public IReadOnlyList<DbtReleasedColumn> ReleasedColumns { get; init; } = Array.Empty<DbtReleasedColumn>();

    public int ReleasedColumnsCount { get; init; }
}

