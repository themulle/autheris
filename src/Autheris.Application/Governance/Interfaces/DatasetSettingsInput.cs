namespace Autheris.Application.Governance.Interfaces;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>
/// One index of the wire form of a key definition (REST PATCH body and MCP arguments). <c>unique</c> is canonical, <c>isUnique</c> an accepted alias.
/// </summary>
public sealed record DatasetIndexDto(
    string Name,
    IReadOnlyList<string> Columns,
    bool? IsUnique = null,
    bool? Unique = null,
    IReadOnlyList<string?>? Directions = null);

/// <summary>Wire form of the declared keys of a dataset; <c>primaryKeyColumns</c> is an accepted alias of <c>primaryKey</c>.</summary>
public sealed record SetDatasetKeysDto(
    IReadOnlyList<string>? PrimaryKey = null,
    IReadOnlyList<string>? PrimaryKeyColumns = null,
    IReadOnlyList<DatasetIndexDto>? Indexes = null,
    IReadOnlyList<string?>? PrimaryKeyDirections = null)
{
    /// <summary>
    /// Builds the domain edit. False for a direction other than the closed strings ASC/DESC, a direction count that differs from the column count,
    /// or contradicting <c>unique</c>/<c>isUnique</c> values; the offending value is never reported.
    /// </summary>
    public bool TryToEdit(out DatasetKeyEdit? edit)
    {
        edit = null;
        var pkColumns = PrimaryKey ?? PrimaryKeyColumns ?? [];
        IReadOnlyList<KeyColumnDirection>? pkDirections = null;
        if (PrimaryKeyDirections is not null && !TryParseDirections(PrimaryKeyDirections, pkColumns.Count, out pkDirections))
        {
            return false;
        }

        var indexes = new List<TableIndexDefinition>();
        foreach (var index in Indexes ?? [])
        {
            if (index is { Unique: not null, IsUnique: not null } && index.Unique != index.IsUnique)
            {
                return false;
            }

            IReadOnlyList<KeyColumnDirection>? indexDirections = null;
            if (index?.Directions is not null && !TryParseDirections(index.Directions, index.Columns?.Count ?? 0, out indexDirections))
            {
                return false;
            }

            indexes.Add(new TableIndexDefinition(
                index?.Name ?? string.Empty,
                index?.Columns ?? [],
                index?.Unique ?? index?.IsUnique ?? false,
                indexDirections));
        }

        edit = new DatasetKeyEdit(pkColumns, indexes, pkDirections);
        return true;
    }

    private static bool TryParseDirections(IReadOnlyList<string?> values, int expectedCount, out IReadOnlyList<KeyColumnDirection>? directions)
    {
        directions = null;
        if (values.Count != expectedCount || values.Count > TableKeyDefinitionValidator.MaxColumnsPerKey)
        {
            return false;
        }

        var parsed = new KeyColumnDirection[values.Count];
        for (var n = 0; n < parsed.Length; n++)
        {
            if (!KeyDirections.TryParse(values[n], out parsed[n]))
            {
                return false;
            }
        }

        directions = parsed;
        return true;
    }
}

/// <summary>Wire form of the required filters of a dataset; an empty object clears them.</summary>
public sealed record SetDatasetRequiredFiltersDto(
    IReadOnlyList<string>? RequiredFilterColumns = null,
    IReadOnlyList<IReadOnlyList<string>>? RequiredFilterColumnGroups = null)
{
    public DatasetRequiredFilters ToDomain() => new(RequiredFilterColumns ?? [], RequiredFilterColumnGroups ?? []);
}

/// <summary>Wire views of a settings snapshot, shared by REST and MCP so both channels answer with the same structure.</summary>
public static class DatasetSettingsView
{
    /// <summary>Key definition with identifiers only; <c>primaryKeyDirections</c> appears only when a column is descending.</summary>
    public static Dictionary<string, object> Keys(TableKeyDefinition definition)
    {
        var view = new Dictionary<string, object>
        {
            ["primaryKey"] = definition.PrimaryKey,
            ["indexes"] = definition.Indexes
        };
        if (KeyDirections.AnyDescending(definition.PrimaryKeyDirections))
        {
            view["primaryKeyDirections"] = KeyDirections.ToWire(definition.PrimaryKeyDirections);
        }

        return view;
    }
}
