namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;

/// <summary>Issue #111: where a persisted dataset tag came from. Admin rows are never replaced by a dbt import.</summary>
public enum DatasetTagSource
{
    Admin = 0,
    Dbt = 1
}

public sealed record DatasetTag(string Tag, DatasetTagSource Source);

/// <summary>Persisted catalog settings of one dataset: tags of all sources, discovery flags, and privacy overrides.</summary>
public sealed record DatasetCatalogSettings(
    IReadOnlyList<DatasetTag> Tags,
    int? MinGroupSize = null,
    bool? NonPersonal = null,
    bool DiscoveryHidden = false,
    bool SamplesDisabled = false,
    IReadOnlyList<string>? HiddenColumns = null);

/// <summary>
/// The discovery protections an edit would loosen against a before-state: <c>discoveryHidden</c> true to false, <c>samplesDisabled</c> true to
/// false, and <c>hiddenColumns</c> when the replacement list drops a currently hidden column (column names compare case-insensitively, like the
/// column validation). An unspecified member never loosens. Loosening is administrator-only.
/// </summary>
public static class DatasetDiscoveryLoosening
{
    public static string[] Of(DatasetCatalogSettings before, bool? discoveryHidden, bool? samplesDisabled, IReadOnlyList<string>? hiddenColumns)
    {
        ArgumentNullException.ThrowIfNull(before);
        var unhide = discoveryHidden == false && before.DiscoveryHidden;
        var samples = samplesDisabled == false && before.SamplesDisabled;
        var columns = false;
        if (hiddenColumns is not null && before.HiddenColumns is { Count: > 0 } current)
        {
            var requested = new HashSet<string>(hiddenColumns, StringComparer.OrdinalIgnoreCase);
            columns = current.Any(c => !requested.Contains(c));
        }

        if (!unhide && !samples && !columns)
        {
            return [];
        }

        var result = new List<string>(3);
        if (unhide)
        {
            result.Add("discoveryHidden");
        }

        if (samples)
        {
            result.Add("samplesDisabled");
        }

        if (columns)
        {
            result.Add("hiddenColumns");
        }

        return [.. result];
    }
}

/// <summary>Result of a catalog settings write: before and after state of one dataset (audit input).</summary>
public sealed record DatasetCatalogChange(TableIdentifier Table, DatasetCatalogSettings Before, DatasetCatalogSettings After)
{
    public bool Changed =>
        Before.MinGroupSize != After.MinGroupSize ||
        Before.NonPersonal != After.NonPersonal ||
        Before.DiscoveryHidden != After.DiscoveryHidden ||
        Before.SamplesDisabled != After.SamplesDisabled ||
        !SequenceEqual(Before.HiddenColumns, After.HiddenColumns) ||
        !Before.Tags.OrderBy(t => t.Tag, StringComparer.Ordinal).ThenBy(t => t.Source)
            .SequenceEqual(After.Tags.OrderBy(t => t.Tag, StringComparer.Ordinal).ThenBy(t => t.Source));

    private static bool SequenceEqual(IReadOnlyList<string>? a, IReadOnlyList<string>? b) =>
        (a ?? []).OrderBy(x => x, StringComparer.Ordinal).SequenceEqual((b ?? []).OrderBy(x => x, StringComparer.Ordinal));
}

/// <summary>Declared key definition edit of a dataset (same shape as the stand-alone key replacement).</summary>
public sealed record DatasetKeyEdit(
    IReadOnlyList<string> PrimaryKey,
    IReadOnlyList<TableIndexDefinition> Indexes,
    IReadOnlyList<KeyColumnDirection>? PrimaryKeyDirections = null);

/// <summary>Required filter columns and column groups of a dataset (conjunction within a group, disjunction across groups).</summary>
public sealed record DatasetRequiredFilters(IReadOnlyList<string> Columns, IReadOnlyList<IReadOnlyList<string>> Groups)
{
    /// <summary>Upper bounds of a stored or submitted definition.</summary>
    public const int MaxGroups = 32;
    public const int MaxColumnsPerGroup = 32;
    public const int MaxColumnNameLength = 256;

    public static DatasetRequiredFilters None { get; } = new([], []);

    public bool IsEmpty => Columns.Count == 0 && Groups.Count == 0;
}

/// <summary>The lifecycle state, declared keys, required filters and catalog settings of one dataset, as read under one consistent view.</summary>
public sealed record DatasetSettingsSnapshot(
    string State,
    TableKeyDefinition Keys,
    DatasetRequiredFilters RequiredFilters,
    DatasetCatalogSettings Catalog,
    bool KeysUnavailable = false,
    bool RequiredFiltersUnavailable = false)
{
    /// <summary>
    /// The table row without columns (tenant rule input). Not part of the entity tag and never returned to callers; null when the store
    /// does not supply it.
    /// </summary>
    public TableMetadata? Target { get; init; }

    /// <summary>
    /// The stored table protection row of the request tenant only (class, mask and writer source; null when that tenant has none). Part of the
    /// entity tag, so a protection-only change alters it and another tenant's row never does.
    /// </summary>
    public ObjectProtection? Protection { get; init; }
}

public enum DatasetSettingsWriteStatus
{
    /// <summary>Committed (or, for a dry run, evaluated); <see cref="DatasetSettingsChange.Changed"/> tells whether anything differs.</summary>
    Written = 0,
    PreconditionFailed = 1,
    /// <summary>A non-administrator write would loosen a discovery protection of the locked row.</summary>
    UnhideRefused = 2,
    InvalidColumns = 3
}

/// <summary>One atomic write of any combination of the dataset settings. A null member is unchanged.</summary>
public sealed record DatasetSettingsWrite(
    TableIdentifier Table,
    Sid Actor,
    string? State = null,
    DatasetKeyEdit? Keys = null,
    DatasetRequiredFilters? RequiredFilters = null,
    IReadOnlyList<string>? ReplaceTags = null,
    IReadOnlyList<string>? AddTags = null,
    IReadOnlyList<string>? RemoveTags = null,
    bool MinGroupSizeSpecified = false,
    int? MinGroupSize = null,
    bool NonPersonalSpecified = false,
    bool? NonPersonal = null,
    bool? DiscoveryHidden = null,
    bool? SamplesDisabled = null,
    IReadOnlyList<string>? HiddenColumns = null)
{
    /// <summary>The tenant whose table protection row is part of the entity tag compared and returned; null leaves protection out of the tag.</summary>
    public TenantId? Tenant { get; init; }

    /// <summary>Resolve an inactive table too (derived from the caller, never from a client flag).</summary>
    public bool IncludeInactive { get; init; }

    /// <summary>Only an administrator may loosen a discovery protection (unhide, re-enable samples, drop a hidden column); see <see cref="DatasetDiscoveryLoosening"/>.</summary>
    public bool AllowUnhide { get; init; }

    /// <summary>Same statements, always rolled back.</summary>
    public bool DryRun { get; init; }

    /// <summary>Parsed <c>If-Match</c> entity tags; null means unconditional.</summary>
    public IReadOnlyList<string>? ExpectedETags { get; init; }
}

/// <summary>Result of an atomic settings write. <see cref="BeforeETag"/> and <see cref="AfterETag"/> are computed under the row lock.</summary>
public sealed record DatasetSettingsChange(
    TableIdentifier Table,
    DatasetSettingsSnapshot Before,
    DatasetSettingsSnapshot After,
    string BeforeETag,
    string AfterETag,
    DatasetSettingsWriteStatus Status = DatasetSettingsWriteStatus.Written)
{
    public bool StateChanged => !string.Equals(Before.State, After.State, StringComparison.Ordinal);

    public bool KeysChanged => !DatasetSettingsDiff.KeysEqual(Before.Keys, After.Keys);

    public bool RequiredFiltersChanged => !DatasetSettingsDiff.FiltersEqual(Before.RequiredFilters, After.RequiredFilters);

    public bool TagsChanged => !DatasetSettingsDiff.TagsEqual(Before.Catalog, After.Catalog);

    public bool PrivacyChanged => Before.Catalog.MinGroupSize != After.Catalog.MinGroupSize || Before.Catalog.NonPersonal != After.Catalog.NonPersonal;

    public bool DiscoveryChanged =>
        Before.Catalog.DiscoveryHidden != After.Catalog.DiscoveryHidden ||
        Before.Catalog.SamplesDisabled != After.Catalog.SamplesDisabled ||
        !DatasetSettingsDiff.SameSet(Before.Catalog.HiddenColumns, After.Catalog.HiddenColumns);

    public bool CatalogChanged => TagsChanged || PrivacyChanged || DiscoveryChanged;

    public bool Structural => StateChanged || KeysChanged || RequiredFiltersChanged;

    public bool Changed => Structural || CatalogChanged;
}

/// <summary>Equality rules of the dataset settings categories (order of sets is irrelevant, the order of key columns is not).</summary>
public static class DatasetSettingsDiff
{
    public static bool SameSet(IReadOnlyList<string>? a, IReadOnlyList<string>? b) =>
        (a ?? []).OrderBy(x => x, StringComparer.Ordinal).SequenceEqual((b ?? []).OrderBy(x => x, StringComparer.Ordinal));

    public static bool TagsEqual(DatasetCatalogSettings a, DatasetCatalogSettings b) =>
        a.Tags.OrderBy(t => t.Tag, StringComparer.Ordinal).ThenBy(t => t.Source)
            .SequenceEqual(b.Tags.OrderBy(t => t.Tag, StringComparer.Ordinal).ThenBy(t => t.Source));

    public static bool KeysEqual(TableKeyDefinition a, TableKeyDefinition b)
    {
        if (!a.PrimaryKey.SequenceEqual(b.PrimaryKey, StringComparer.OrdinalIgnoreCase) ||
            !DirectionsEqual(a.PrimaryKeyDirections, b.PrimaryKeyDirections) ||
            a.Indexes.Count != b.Indexes.Count)
        {
            return false;
        }

        var left = a.Indexes.OrderBy(i => i.Name, StringComparer.Ordinal).ToList();
        var right = b.Indexes.OrderBy(i => i.Name, StringComparer.Ordinal).ToList();
        for (var i = 0; i < left.Count; i++)
        {
            if (!string.Equals(left[i].Name, right[i].Name, StringComparison.Ordinal) ||
                left[i].IsUnique != right[i].IsUnique ||
                !left[i].Columns.SequenceEqual(right[i].Columns, StringComparer.OrdinalIgnoreCase) ||
                !DirectionsEqual(left[i].Directions, right[i].Directions))
            {
                return false;
            }
        }

        return true;
    }

    public static bool FiltersEqual(DatasetRequiredFilters a, DatasetRequiredFilters b) =>
        CanonicalColumns(a.Columns).SequenceEqual(CanonicalColumns(b.Columns), StringComparer.Ordinal) &&
        CanonicalGroups(a.Groups).SequenceEqual(CanonicalGroups(b.Groups), StringComparer.Ordinal);

    /// <summary>Columns lower-cased, distinct and ordered (the match is case-insensitive).</summary>
    public static string[] CanonicalColumns(IReadOnlyList<string> columns) =>
        columns.Select(c => c.Trim().ToLowerInvariant()).Distinct(StringComparer.Ordinal).OrderBy(c => c, StringComparer.Ordinal).ToArray();

    /// <summary>Each group canonical, the groups distinct and ordered; one string per group.</summary>
    public static string[] CanonicalGroups(IReadOnlyList<IReadOnlyList<string>> groups) =>
        groups.Select(g => string.Join('\u001f', CanonicalColumns(g))).Distinct(StringComparer.Ordinal).OrderBy(g => g, StringComparer.Ordinal).ToArray();

    private static bool DirectionsEqual(IReadOnlyList<KeyColumnDirection>? a, IReadOnlyList<KeyColumnDirection>? b) =>
        (KeyDirections.Canonical(a) ?? []).SequenceEqual(KeyDirections.Canonical(b) ?? []);
}
