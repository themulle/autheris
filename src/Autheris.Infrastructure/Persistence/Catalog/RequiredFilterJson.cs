namespace Autheris.Infrastructure.Persistence.Catalog;

using System.Collections.Immutable;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>A stored required filter definition could not be read. Callers deny the table (fail closed); it never reads as "no filters".</summary>
internal sealed class RequiredFilterDefinitionException(string message) : Exception(message);

/// <summary>
/// Persistence form of the required filter columns and groups in <c>TABLES.required_filter_columns_json</c>. Written as
/// <c>{"columns":[...],"groups":[[...]]}</c>; the legacy form (a plain array of column names) and a missing value (none) are still read.
/// Anything else is refused with <see cref="RequiredFilterDefinitionException"/>.
/// </summary>
internal static class RequiredFilterJson
{
    private const int MaxDepth = 8;

    /// <summary>The value to store; null (no filters at all) is stored as NULL.</summary>
    internal static string? Serialize(ImmutableArray<string> columns, ImmutableArray<ImmutableArray<string>> groups)
    {
        var cols = columns.IsDefaultOrEmpty ? [] : columns.ToArray();
        var grps = groups.IsDefaultOrEmpty
            ? []
            : groups.Where(g => !g.IsDefaultOrEmpty).Select(g => g.ToArray()).ToArray();
        if (cols.Length == 0 && grps.Length == 0)
        {
            return null;
        }

        return JsonSerializer.Serialize(new { columns = cols, groups = grps });
    }

    internal static (ImmutableArray<string> Columns, ImmutableArray<ImmutableArray<string>> Groups) Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return (ImmutableArray<string>.Empty, ImmutableArray<ImmutableArray<string>>.Empty);
        }

        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = MaxDepth });
            var root = doc.RootElement;
            switch (root.ValueKind)
            {
                case JsonValueKind.Array:
                    return (ReadColumns(root), ImmutableArray<ImmutableArray<string>>.Empty);
                case JsonValueKind.Object:
                    var columns = ImmutableArray<string>.Empty;
                    var groups = ImmutableArray<ImmutableArray<string>>.Empty;
                    var seenColumns = false;
                    var seenGroups = false;
                    foreach (var member in root.EnumerateObject())
                    {
                        if (!seenColumns && string.Equals(member.Name, "columns", StringComparison.Ordinal))
                        {
                            seenColumns = true;
                            columns = ReadColumns(member.Value);
                        }
                        else if (!seenGroups && string.Equals(member.Name, "groups", StringComparison.Ordinal))
                        {
                            seenGroups = true;
                            groups = ReadGroups(member.Value);
                        }
                        else
                        {
                            throw new RequiredFilterDefinitionException("The stored required filter definition has an unknown member.");
                        }
                    }

                    return (columns, groups);
                default:
                    throw new RequiredFilterDefinitionException("The stored required filter definition has an unsupported shape.");
            }
        }
        catch (JsonException)
        {
            throw new RequiredFilterDefinitionException("The stored required filter definition is not valid JSON.");
        }
    }

    private static ImmutableArray<string> ReadColumns(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            throw new RequiredFilterDefinitionException("The stored required filter columns are not a list.");
        }

        var builder = ImmutableArray.CreateBuilder<string>();
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || builder.Count >= DatasetRequiredFilters.MaxColumnsPerGroup)
            {
                throw new RequiredFilterDefinitionException("The stored required filter columns are invalid.");
            }

            var name = item.GetString();
            if (string.IsNullOrWhiteSpace(name) || name.Length > DatasetRequiredFilters.MaxColumnNameLength)
            {
                throw new RequiredFilterDefinitionException("The stored required filter columns are invalid.");
            }

            builder.Add(name);
        }

        return builder.ToImmutable();
    }

    private static ImmutableArray<ImmutableArray<string>> ReadGroups(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            throw new RequiredFilterDefinitionException("The stored required filter groups are not a list.");
        }

        var builder = ImmutableArray.CreateBuilder<ImmutableArray<string>>();
        foreach (var group in element.EnumerateArray())
        {
            if (builder.Count >= DatasetRequiredFilters.MaxGroups)
            {
                throw new RequiredFilterDefinitionException("The stored required filter groups are invalid.");
            }

            builder.Add(ReadColumns(group));
        }

        return builder.ToImmutable();
    }
}
