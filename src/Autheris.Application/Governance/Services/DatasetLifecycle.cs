namespace Autheris.Application.Governance.Services;

using Autheris.Domain.Model;

/// <summary>
/// The lifecycle state of a dataset: <c>active</c>, <c>deprecated</c> (still queryable), <c>quarantined</c> and <c>inactive</c> (both disabled).
/// The state is derived from <see cref="Table.IsActive"/> plus a reserved <see cref="Table.SourceMeta"/> marker.
/// </summary>
public static class DatasetLifecycle
{
    internal const string StateSourceMetaKey = "autheris.lifecycle_state";

    /// <summary>The closed set of valid states.</summary>
    public static readonly IReadOnlyList<string> States = ["active", "quarantined", "deprecated", "inactive"];

    /// <summary>Normalizes (trim, case-insensitive) a requested state; false for anything outside the closed set.</summary>
    public static bool TryNormalize(string? value, out string state)
    {
        state = string.Empty;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var normalized = value.Trim().ToLowerInvariant();
        foreach (var known in States)
        {
            if (string.Equals(known, normalized, StringComparison.Ordinal))
            {
                state = known;
                return true;
            }
        }

        return false;
    }

    public static string Resolve(Table table)
    {
        ArgumentNullException.ThrowIfNull(table);
        if (table.SourceMeta is not null &&
            table.SourceMeta.TryGetValue(StateSourceMetaKey, out var stored) &&
            !string.IsNullOrWhiteSpace(stored))
        {
            var normalized = stored.Trim().ToLowerInvariant();
            if (!table.IsActive && normalized is "quarantined" or "inactive")
            {
                return normalized;
            }

            if (table.IsActive && normalized is "deprecated" or "active")
            {
                return normalized;
            }
        }

        return table.IsActive ? "active" : "inactive";
    }

    /// <summary>
    /// True when the stored state disables the dataset on purpose (<c>quarantined</c> or <c>inactive</c>, written by a governance decision).
    /// Such a state is never lifted by a catalog write of another origin, whatever <c>deactivated_by</c> says.
    /// </summary>
    public static bool HasDenyingState(Table table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return !table.IsActive &&
               table.SourceMeta is not null &&
               table.SourceMeta.TryGetValue(StateSourceMetaKey, out var stored) &&
               stored?.Trim().ToLowerInvariant() is "quarantined" or "inactive";
    }

    public static Table Apply(Table table, string newState)
    {
        ArgumentNullException.ThrowIfNull(table);
        // Deprecated datasets stay queryable (IsActive = true); quarantined and inactive datasets are disabled (IsActive = false).
        // Every state except active keeps a lifecycle marker in the reserved SourceMeta, so a disabling decision can be told from a
        // deactivation that another origin (sync, product freshness) wrote. An explicit state change ends such an origin marker.
        var isActive = newState is "active" or "deprecated";
        IReadOnlyDictionary<string, string>? updatedMeta = table.SourceMeta;
        if (table.SourceMeta is not null || newState is "quarantined" or "deprecated" or "inactive")
        {
            var copy = table.SourceMeta is not null
                ? new Dictionary<string, string>(table.SourceMeta, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            copy.Remove(Autheris.Application.Catalog.Services.CatalogActivationOrigins.MetaKey);
            if (newState is "quarantined" or "deprecated" or "inactive")
            {
                copy[StateSourceMetaKey] = newState;
            }
            else
            {
                copy.Remove(StateSourceMetaKey);
            }

            updatedMeta = copy.Count > 0 ? copy : null;
        }

        return table with
        {
            IsActive = isActive,
            SourceMeta = updatedMeta
        };
    }
}
