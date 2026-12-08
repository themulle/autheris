namespace Autheris.Application.Governance.Services;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>
/// Strong entity tag of the combined dataset settings: the lowercase hex SHA-256 of a canonical JSON of state, keys, required filters, catalog
/// settings and the stored table protection row. The input is limited to these fields (never the source metadata beyond the lifecycle state, audit data or sample values) and is
/// independent of the order of sets, so the same settings always give the same tag.
/// </summary>
public static class DatasetSettingsETag
{
    public static string Compute(DatasetSettingsSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var catalog = snapshot.Catalog;
        var canonical = new
        {
            state = snapshot.State,
            keysUnavailable = snapshot.KeysUnavailable,
            primaryKey = snapshot.Keys.PrimaryKey,
            primaryKeyDirections = KeyDirections.ToWire(snapshot.Keys.PrimaryKeyDirections),
            indexes = snapshot.Keys.Indexes
                .OrderBy(i => i.Name, StringComparer.Ordinal)
                .Select(i => new { name = i.Name, columns = i.Columns, unique = i.IsUnique, directions = KeyDirections.ToWire(i.Directions) })
                .ToArray(),
            requiredFiltersUnavailable = snapshot.RequiredFiltersUnavailable,
            requiredColumns = DatasetSettingsDiff.CanonicalColumns(snapshot.RequiredFilters.Columns),
            requiredGroups = DatasetSettingsDiff.CanonicalGroups(snapshot.RequiredFilters.Groups),
            tags = catalog.Tags
                .OrderBy(t => t.Tag, StringComparer.Ordinal)
                .ThenBy(t => t.Source)
                .Select(t => new { tag = t.Tag, source = (int)t.Source })
                .ToArray(),
            minGroupSize = catalog.MinGroupSize,
            nonPersonal = catalog.NonPersonal,
            discoveryHidden = catalog.DiscoveryHidden,
            samplesDisabled = catalog.SamplesDisabled,
            hiddenColumns = (catalog.HiddenColumns ?? []).OrderBy(c => c, StringComparer.Ordinal).ToArray(),
            protection = snapshot.Protection is null
                ? null
                : new
                {
                    @class = snapshot.Protection.Class?.ToString(),
                    mask = snapshot.Protection.MaskCategory,
                    source = snapshot.Protection.Source
                }
        };

        var json = JsonSerializer.SerializeToUtf8Bytes(canonical);
        return Convert.ToHexStringLower(SHA256.HashData(json));
    }
}
