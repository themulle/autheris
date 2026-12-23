namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Model;

/// <summary>The catalog texts a reviewed proposal can set.</summary>
public enum ReviewedText
{
    DisplayName,
    Description,
    SearchTerms,
    Granularity,

    /// <summary>The glossary terms of a table or column: a JSON array of term ids.</summary>
    Terms,
    LogicalTable,
    TableRole,
    MainTable
}

/// <summary>
/// One approved text. <paramref name="Expected"/> is the stored value the approval was given for, <paramref name="Origin"/> the id of the proposal.
/// </summary>
/// <param name="Column">The column, or null for a text of the table.</param>
public sealed record ReviewedTextEdit(string? Column, ReviewedText Field, string? Expected, string Value, string Origin);

public enum ReviewedTextState
{
    /// <summary>The catalog holds the value the approval was given for.</summary>
    AsExpected,

    /// <summary>The catalog already holds exactly the approved value.</summary>
    InPlace,

    Changed,
    ColumnMissing
}

/// <summary>
/// Texts a person approved. The table keeps them where every reader looks (display name, description, search terms, granularity) and records in a
/// reserved key which fields were approved and by which proposal. The catalog merge uses that record: an automatic source never replaces or clears an
/// approved text, and it cannot claim an approval of its own.
/// </summary>
public static class ReviewedCatalogTexts
{
    /// <summary>Reserved key of the table source meta and the column meta: a JSON object from field to the id of the proposal that set it.</summary>
    public const string MarkerKey = "autheris.reviewed_texts";

    /// <summary>Reserved source meta key of the table granularity (what one row stands for).</summary>
    public const string GranularityKey = "autheris.granularity";

    private const string ColumnTermsKey = "autheris." + CatalogSearchTerms.MetaKey;

    /// <summary>The glossary bindings of a table: fields without a place of their own, kept under a reserved meta key.</summary>
    private static readonly ReviewedText[] Bindings = [ReviewedText.Terms, ReviewedText.LogicalTable, ReviewedText.TableRole, ReviewedText.MainTable];

    /// <summary>The stored glossary binding, or null when none was approved: a value another source wrote under the reserved key does not count.</summary>
    public static string? ApprovedBinding(IReadOnlyDictionary<string, string>? meta, ReviewedText field) =>
        Get(meta, BindingKey(field)) is { Length: > 0 } value && Origins(meta).ContainsKey(field) ? value : null;

    private static string BindingKey(ReviewedText field) => field switch
    {
        ReviewedText.Terms => "autheris.terms",
        ReviewedText.LogicalTable => "autheris.logical_table",
        ReviewedText.TableRole => "autheris.table_role",
        ReviewedText.MainTable => "autheris.main_table",
        _ => throw new ArgumentOutOfRangeException(nameof(field)),
    };

    public static string? GranularityOf(Table table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return NullIfEmpty(Get(table.SourceMeta, GranularityKey));
    }

    /// <summary>The stored value of a text in the form proposals use: search terms as a JSON array, an empty text as null.</summary>
    public static string? Read(Table table, ReviewedText field)
    {
        ArgumentNullException.ThrowIfNull(table);
        return NullIfEmpty(field switch
        {
            ReviewedText.DisplayName => table.DisplayName,
            ReviewedText.Description => table.Description,
            ReviewedText.SearchTerms => CatalogSearchTerms.Serialize(CatalogSearchTerms.OfTable(table)),
            ReviewedText.Granularity => Get(table.SourceMeta, GranularityKey),
            _ => ApprovedBinding(table.SourceMeta, field),
        });
    }

    /// <inheritdoc cref="Read(Table, ReviewedText)"/>
    public static string? Read(TableColumn column, ReviewedText field)
    {
        ArgumentNullException.ThrowIfNull(column);
        return NullIfEmpty(field switch
        {
            ReviewedText.DisplayName => column.DisplayName,
            ReviewedText.Description => column.Description,
            ReviewedText.SearchTerms => CatalogSearchTerms.Serialize(CatalogSearchTerms.OfColumn(column)),
            ReviewedText.Terms => ApprovedBinding(column.Meta, field),
            _ => null,
        });
    }

    /// <summary>Which approved proposal set the fields of a table or column (empty when none).</summary>
    public static IReadOnlyDictionary<ReviewedText, string> Origins(IReadOnlyDictionary<string, string>? meta)
    {
        if (Get(meta, MarkerKey) is not { Length: > 0 } json)
        {
            return new Dictionary<ReviewedText, string>();
        }

        try
        {
            var raw = JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? [];
            return raw.Where(e => Enum.TryParse<ReviewedText>(e.Key, out _)).ToDictionary(e => Enum.Parse<ReviewedText>(e.Key), e => e.Value);
        }
        catch (JsonException)
        {
            return new Dictionary<ReviewedText, string>();
        }
    }

    public static ReviewedTextState Compare(TableMetadata stored, ReviewedTextEdit edit)
    {
        ArgumentNullException.ThrowIfNull(stored);
        ArgumentNullException.ThrowIfNull(edit);
        string? current;
        if (edit.Column is null)
        {
            current = Read(stored.Table, edit.Field);
        }
        else if (Find(stored, edit.Column) is { } column)
        {
            current = Read(column, edit.Field);
        }
        else
        {
            return ReviewedTextState.ColumnMissing;
        }

        return string.Equals(current, edit.Value, StringComparison.Ordinal) ? ReviewedTextState.InPlace
            : string.Equals(current, NullIfEmpty(edit.Expected), StringComparison.Ordinal) ? ReviewedTextState.AsExpected
            : ReviewedTextState.Changed;
    }

    /// <summary>The stored table with the texts applied. Its columns are only the changed ones: a write keeps the columns it does not name.</summary>
    public static TableMetadata Apply(TableMetadata stored, IReadOnlyCollection<ReviewedTextEdit> edits)
    {
        ArgumentNullException.ThrowIfNull(stored);
        ArgumentNullException.ThrowIfNull(edits);
        var table = stored.Table;
        foreach (var edit in edits.Where(e => e.Column is null))
        {
            var meta = Marked(table.SourceMeta, edit);
            table = edit.Field switch
            {
                ReviewedText.DisplayName => table with { DisplayName = edit.Value, SourceMeta = meta },
                ReviewedText.Description => table with { Description = edit.Value, SourceMeta = meta },
                ReviewedText.SearchTerms => table with { SourceMeta = With(meta, CatalogSearchTerms.TableMetaKey, edit.Value) },
                ReviewedText.Granularity => table with { SourceMeta = With(meta, GranularityKey, edit.Value) },
                _ => table with { SourceMeta = With(meta, BindingKey(edit.Field), edit.Value) },
            };
        }

        var columns = new List<TableColumn>();
        foreach (var group in edits.Where(e => e.Column is not null).GroupBy(e => e.Column!, StringComparer.OrdinalIgnoreCase))
        {
            var column = Find(stored, group.Key) ?? throw new InvalidOperationException("An approved text names a column the table does not have.");
            foreach (var edit in group)
            {
                var meta = Marked(column.Meta, edit);
                column = edit.Field switch
                {
                    ReviewedText.DisplayName => Copy(column, edit.Value, column.Description, meta),
                    ReviewedText.Description => Copy(column, column.DisplayName, edit.Value, meta),
                    ReviewedText.SearchTerms => Copy(column, column.DisplayName, column.Description, With(meta, ColumnTermsKey, edit.Value)),
                    ReviewedText.Terms => Copy(column, column.DisplayName, column.Description, With(meta, BindingKey(edit.Field), edit.Value)),
                    _ => throw new InvalidOperationException("This text belongs to a table, not to a column."),
                };
            }

            columns.Add(column);
        }

        return stored with { Table = table, Columns = columns };
    }

    /// <summary>The approved texts of <paramref name="stored"/> carried into a merged table; a record of approval the write brought itself is dropped.</summary>
    internal static Table Keep(Table merged, Table stored)
    {
        var approved = Origins(stored.SourceMeta);
        if (approved.Count == 0)
        {
            return merged.SourceMeta?.ContainsKey(MarkerKey) == true ? merged with { SourceMeta = Without(merged.SourceMeta) } : merged;
        }

        var meta = With(merged.SourceMeta, MarkerKey, stored.SourceMeta![MarkerKey]);
        CopyWhen(approved.ContainsKey(ReviewedText.SearchTerms), stored.SourceMeta, meta, CatalogSearchTerms.TableMetaKey);
        CopyWhen(approved.ContainsKey(ReviewedText.Granularity), stored.SourceMeta, meta, GranularityKey);
        foreach (var field in Bindings)
        {
            CopyWhen(approved.ContainsKey(field), stored.SourceMeta, meta, BindingKey(field));
        }

        return merged with
        {
            DisplayName = approved.ContainsKey(ReviewedText.DisplayName) ? stored.DisplayName : merged.DisplayName,
            Description = approved.ContainsKey(ReviewedText.Description) ? stored.Description : merged.Description,
            SourceMeta = meta
        };
    }

    /// <summary>
    /// The same for the columns. A definition write (<paramref name="isDefinition"/>) is made by a person: a description it states replaces the
    /// approved one, which then no longer counts as approved.
    /// </summary>
    internal static List<TableColumn> Keep(List<TableColumn> merged, IReadOnlyList<TableColumn> stored, bool isDefinition)
    {
        var byName = stored.Where(c => c.Meta.ContainsKey(MarkerKey)).DistinctBy(c => c.ColumnName, StringComparer.OrdinalIgnoreCase).ToDictionary(c => c.ColumnName, StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < merged.Count; i++)
        {
            var column = merged[i];
            if (!byName.TryGetValue(column.ColumnName, out var source))
            {
                if (column.Meta.ContainsKey(MarkerKey))
                {
                    merged[i] = Copy(column, column.DisplayName, column.Description, Without(column.Meta) ?? new Dictionary<string, string>());
                }

                continue;
            }

            var approved = new Dictionary<ReviewedText, string>(Origins(source.Meta));
            if (isDefinition && !string.Equals(column.Description, source.Description, StringComparison.Ordinal))
            {
                approved.Remove(ReviewedText.Description);
            }

            var meta = With(column.Meta, MarkerKey, Serialize(approved));
            CopyWhen(approved.ContainsKey(ReviewedText.SearchTerms), source.Meta, meta, ColumnTermsKey);
            CopyWhen(approved.ContainsKey(ReviewedText.Terms), source.Meta, meta, BindingKey(ReviewedText.Terms));
            merged[i] = Copy(
                column,
                approved.ContainsKey(ReviewedText.DisplayName) ? source.DisplayName : column.DisplayName,
                approved.ContainsKey(ReviewedText.Description) ? source.Description : column.Description,
                meta);
        }

        return merged;
    }

    private static TableColumn? Find(TableMetadata table, string column) =>
        table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, column, StringComparison.OrdinalIgnoreCase));

    private static Dictionary<string, string> Marked(IReadOnlyDictionary<string, string>? meta, ReviewedTextEdit edit) =>
        With(meta, MarkerKey, Serialize(new Dictionary<ReviewedText, string>(Origins(meta)) { [edit.Field] = edit.Origin }));

    private static string Serialize(Dictionary<ReviewedText, string> origins) =>
        JsonSerializer.Serialize(origins.OrderBy(o => o.Key).ToDictionary(o => o.Key.ToString(), o => o.Value));

    private static Dictionary<string, string> With(IReadOnlyDictionary<string, string>? meta, string key, string value) =>
        new(meta ?? new Dictionary<string, string>(), StringComparer.OrdinalIgnoreCase) { [key] = value };

    private static Dictionary<string, string>? Without(IReadOnlyDictionary<string, string> meta)
    {
        var copy = new Dictionary<string, string>(meta, StringComparer.OrdinalIgnoreCase);
        copy.Remove(MarkerKey);
        return copy.Count == 0 ? null : copy;
    }

    private static void CopyWhen(bool approved, IReadOnlyDictionary<string, string> source, Dictionary<string, string> target, string key)
    {
        if (approved && source.TryGetValue(key, out var value))
        {
            target[key] = value;
        }
    }

    private static string? Get(IReadOnlyDictionary<string, string>? meta, string key) => meta is not null && meta.TryGetValue(key, out var value) ? value : null;

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;

    // TableColumn is a class without `with`, so every property is listed.
    private static TableColumn Copy(TableColumn c, string? displayName, string? description, IReadOnlyDictionary<string, string> meta) => new()
    {
        Id = c.Id,
        TableId = c.TableId,
        ColumnName = c.ColumnName,
        DisplayName = displayName,
        DataType = c.DataType,
        Collation = c.Collation,
        LengthSemantics = c.LengthSemantics,
        WriteProtected = c.WriteProtected,
        DiscoveryHidden = c.DiscoveryHidden,
        Role = c.Role,
        Description = description,
        LongDescription = c.LongDescription,
        Texts = c.Texts,
        DocumentationSource = c.DocumentationSource,
        Meta = meta
    };
}
