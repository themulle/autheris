namespace Autheris.Application.Common.Interfaces;

using Autheris.Domain.Security;

/// <summary>
/// The dataset settings of the catalog: catalog tags, privacy and discovery overlays, the atomic dataset settings snapshot and write, and the
/// table protection part of its entity tag. Every governance store implements all members; there are no defaults that fail at run time.
/// </summary>
public interface IDatasetSettingsRepository : ITableMetadataRepository
{
    /// <summary>
    /// Issue #111: the persisted catalog tags and discovery settings of an active table, or null when the table is
    /// unknown or inactive. <paramref name="strict"/> (admin read mode) throws on any store error instead of degrading to the secure value.
    /// </summary>
    Task<DatasetCatalogSettings?> GetDatasetCatalogSettingsAsync(TableIdentifier table, bool strict = true, CancellationToken ct = default);

    /// <summary>
    /// Issue #111: replaces the tags of one <paramref name="source"/> (admin replaces only admin rows, dbt only dbt rows; a tag present as admin
    /// stays admin) in one transaction with the before read. No epoch bump (tags are not policy inputs). Null when the table is unknown or inactive.
    /// </summary>
    Task<DatasetCatalogChange?> ReplaceDatasetTagsAsync(
        TableIdentifier table, IReadOnlyList<string> tags, DatasetTagSource source, Sid actor, CancellationToken ct = default);

    /// <summary>Issue #111: adds and removes admin-source tags (a dbt row of a removed tag is kept) in one transaction. Null when the table is unknown or inactive.</summary>
    Task<DatasetCatalogChange?> ChangeDatasetTagsAsync(
        TableIdentifier table, IReadOnlyList<string> add, IReadOnlyList<string> remove, Sid actor, CancellationToken ct = default);

    /// <summary>Issue #448: sets the minimum group size and non-personal table overlay in one transaction. Null when the table is unknown or inactive.</summary>
    Task<DatasetCatalogChange?> SetDatasetPrivacyAsync(
        TableIdentifier table, int? minGroupSize, bool? nonPersonal, Sid actor, CancellationToken ct = default);

    /// <summary>
    /// Sets discovery visibility flags and hidden columns in one transaction with the before read. With <paramref name="tightenOnly"/> the
    /// write never loosens the locked before-state: a flag stays set and the hidden columns are the union of the stored and requested lists,
    /// so a protection added concurrently after the caller's own check cannot be lifted by a non-administrator's write.
    /// </summary>
    Task<DatasetCatalogChange?> SetDatasetDiscoveryAsync(
        TableIdentifier table, bool? discoveryHidden, bool? samplesDisabled, IReadOnlyList<string>? hiddenColumns, Sid actor, bool tightenOnly = false,
        CancellationToken ct = default);

    /// <summary>
    /// Reads the lifecycle state, declared keys, required filters and catalog settings of a dataset as one snapshot. Null when the table is unknown,
    /// or inactive while <paramref name="includeInactive"/> is false. An unreadable stored key or filter definition is flagged on the snapshot, never thrown.
    /// </summary>
    Task<DatasetSettingsSnapshot?> GetDatasetSettingsAsync(TableIdentifier table, bool includeInactive, CancellationToken ct = default);

    /// <summary>
    /// The stored table protection row (class, mask, writer source); null when the table has none. It is the protection part of the dataset
    /// settings entity tag. Stores without protection return null.
    /// </summary>
    Task<ObjectProtection?> GetTableProtectionAsync(TableIdentifier table, CancellationToken ct = default)
        => Task.FromResult<ObjectProtection?>(null);

    /// <summary>
    /// Applies any combination of state, keys, required filters and catalog settings in ONE transaction: the table row is locked, the entity tag
    /// precondition is compared against the locked state, all writes run in a fixed order, the catalog version and the table epoch are bumped once and
    /// the transaction commits. A dry run runs the same statements and always rolls back. Any exception rolls back everything and propagates
    /// (<c>TableDefinitionException</c> for an invalid key definition). Null when the table is unknown (or inactive without
    /// <see cref="DatasetSettingsWrite.IncludeInactive"/>).
    /// </summary>
    Task<DatasetSettingsChange?> ApplyDatasetSettingsAsync(DatasetSettingsWrite write, CancellationToken ct = default);

    /// <summary>
    /// <see cref="ApplyDatasetSettingsAsync"/> plus one rank-aware table protection write in the SAME transaction: the table row lock, the settings
    /// writes, the protection upsert with its redundant column cleanup and epoch bump, and the required protection audit all commit together
    /// or not at all. A refused settings precondition or a rejected protection write leaves nothing written.
    /// </summary>
    Task<Autheris.Application.Governance.Classification.DatasetSettingsProtectionResult> ApplyDatasetSettingsWithProtectionAsync(
        DatasetSettingsWrite write,
        Autheris.Application.Governance.Classification.DatasetProtectionPart protection,
        CancellationToken ct = default);
}
