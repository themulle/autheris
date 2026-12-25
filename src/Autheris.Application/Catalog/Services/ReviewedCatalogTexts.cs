namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Catalog.Discovery;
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
/// reserved key which fields were approved and by which proposal. The catalog merge uses that record for every write, so there is one rule for all
/// sources: no source replaces or clears an approved text or claims an approval of its own, and a different text it brings is kept beside the approved
/// one, where the review shows it. Only a person replaces an approved text, by approving another proposal or by a direct edit.
/// </summary>
public static class ReviewedCatalogTexts
{
    /// <summary>Reserved key of the table source meta and the column meta: a JSON object from field to the id of the proposal that set it.</summary>
    public const string MarkerKey = "autheris.reviewed_texts";

    /// <summary>Reserved key of the same places: a JSON object from an approved field to the different text a source brought last.</summary>
    public const string SourceTextsKey = "autheris.source_texts";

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
    public static IReadOnlyDictionary<ReviewedText, string> Origins(IReadOnlyDictionary<string, string>? meta) => ReadFields(meta, MarkerKey);

    /// <summary>The different texts sources brought for approved fields (empty when none).</summary>
    public static IReadOnlyDictionary<ReviewedText, string> SourceTexts(IReadOnlyDictionary<string, string>? meta) => ReadFields(meta, SourceTextsKey);

    /// <summary>The origin of a text and the different text of a source, for the table or one column. Null when the field was not approved.</summary>
    public static (string Origin, string? SourceText)? Approval(TableMetadata table, string? column, ReviewedText field)
    {
        ArgumentNullException.ThrowIfNull(table);
        var meta = column is null ? table.Table.SourceMeta : Find(table, column)?.Meta;
        return Origins(meta).TryGetValue(field, out var origin) ? (origin, SourceTexts(meta).GetValueOrDefault(field)) : null;
    }

    /// <summary>True when both tables hold the same record of different source texts.</summary>
    internal static bool SameSourceTexts(TableMetadata left, TableMetadata right) =>
        Get(left.Table.SourceMeta, SourceTextsKey) == Get(right.Table.SourceMeta, SourceTextsKey)
        && left.Columns.All(c => Get(c.Meta, SourceTextsKey) == Get(Find(right, c.ColumnName)?.Meta, SourceTextsKey));

    private static readonly Dictionary<string, ReviewedText> FieldNames = Enum.GetValues<ReviewedText>().ToDictionary(f => f.ToString(), StringComparer.Ordinal);

    /// <summary>Reads a record. Only exact field names with a text count. Metadata can hold anything, so a value that is no record reads as an empty one.</summary>
    private static Dictionary<ReviewedText, string> ReadFields(IReadOnlyDictionary<string, string>? meta, string key)
    {
        var fields = new Dictionary<ReviewedText, string>();
        if (Get(meta, key) is not { Length: > 0 } json)
        {
            return fields;
        }

        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind == JsonValueKind.Object)
            {
                foreach (var entry in document.RootElement.EnumerateObject())
                {
                    if (FieldNames.TryGetValue(entry.Name, out var field) && entry.Value.ValueKind == JsonValueKind.String)
                    {
                        fields[field] = entry.Value.GetString()!;
                    }
                }
            }

            return fields;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
        {
            // Not JSON, or JSON with text that is not valid Unicode.
            return [];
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

    /// <summary>
    /// The approved texts of <paramref name="stored"/> carried into a merged table; a record of approval the write brought itself is dropped. A definition
    /// states no texts of the table, so a direct edit changes none of them here.
    /// </summary>
    internal static Table Keep(Table merged, Table stored, TableMetadata incoming)
    {
        var approved = ReadFields(stored.SourceMeta, MarkerKey);
        if (approved.Count == 0)
        {
            return HasRecord(merged.SourceMeta) ? merged with { SourceMeta = Without(merged.SourceMeta!) } : merged;
        }

        var sourceTexts = incoming.WriteIntent.IsDirectEdit
            ? ReadFields(stored.SourceMeta, SourceTextsKey)
            : Differing(approved.Keys, f => Bindings.Contains(f) ? Get(merged.SourceMeta, BindingKey(f)) : Read(merged, f), f => Read(stored, f), stored.SourceMeta, StatesTexts(incoming, incoming.Table.SourceMeta));
        var meta = Recorded(merged.SourceMeta, approved, sourceTexts);
        CopyWhen(approved.ContainsKey(ReviewedText.SearchTerms), stored.SourceMeta!, meta, CatalogSearchTerms.TableMetaKey);
        CopyWhen(approved.ContainsKey(ReviewedText.Granularity), stored.SourceMeta!, meta, GranularityKey);
        foreach (var field in Bindings)
        {
            CopyWhen(approved.ContainsKey(field), stored.SourceMeta!, meta, BindingKey(field));
        }

        return merged with
        {
            DisplayName = approved.ContainsKey(ReviewedText.DisplayName) ? stored.DisplayName : merged.DisplayName,
            Description = approved.ContainsKey(ReviewedText.Description) ? stored.Description : merged.Description,
            SourceMeta = meta
        };
    }

    /// <summary>
    /// The same for the columns. A direct edit states the column descriptions: one that differs replaces the approved text, which then no longer counts as
    /// approved.
    /// </summary>
    internal static List<TableColumn> Keep(List<TableColumn> merged, IReadOnlyList<TableColumn> stored, TableMetadata incoming)
    {
        var approvedColumns = stored.Where(c => c.Meta.ContainsKey(MarkerKey)).DistinctBy(c => c.ColumnName, StringComparer.OrdinalIgnoreCase).ToDictionary(c => c.ColumnName, StringComparer.OrdinalIgnoreCase);
        var written = approvedColumns.Count == 0
            ? []
            : incoming.Columns.DistinctBy(c => c.ColumnName, StringComparer.OrdinalIgnoreCase).ToDictionary(c => c.ColumnName, c => c.Meta, StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < merged.Count; i++)
        {
            var column = merged[i];
            if (!approvedColumns.TryGetValue(column.ColumnName, out var source))
            {
                if (HasRecord(column.Meta))
                {
                    merged[i] = Copy(column, column.DisplayName, column.Description, Without(column.Meta) ?? []);
                }

                continue;
            }

            // A column the write does not name is carried over as it is stored.
            if (!written.TryGetValue(column.ColumnName, out var writtenMeta))
            {
                continue;
            }

            var approved = ReadFields(source.Meta, MarkerKey);
            var isDirectEdit = incoming.WriteIntent.IsDirectEdit;
            if (isDirectEdit && !string.Equals(column.Description, source.Description, StringComparison.Ordinal))
            {
                approved.Remove(ReviewedText.Description);
            }

            var sourceTexts = isDirectEdit
                ? ReadFields(source.Meta, SourceTextsKey)
                : Differing(approved.Keys, f => f == ReviewedText.Terms ? Get(column.Meta, BindingKey(f)) : Read(column, f), f => Read(source, f), source.Meta, StatesTexts(incoming, writtenMeta));
            var meta = Recorded(column.Meta, approved, sourceTexts);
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

    /// <summary>
    /// False for a write that only carries the stored state forward (a mask or governance import): it brings the record itself and says nothing about the
    /// texts of a source. A model sync also starts from the stored state, but states every text.
    /// </summary>
    private static bool StatesTexts(TableMetadata incoming, IReadOnlyDictionary<string, string>? writtenMeta) =>
        incoming.WriteIntent.IncomingOwnsModelIdentity || writtenMeta?.ContainsKey(MarkerKey) != true;

    private static Dictionary<ReviewedText, string> Differing(
        IEnumerable<ReviewedText> approved,
        Func<ReviewedText, string?> brought,
        Func<ReviewedText, string?> stored,
        IReadOnlyDictionary<string, string>? storedMeta,
        bool statesTexts)
    {
        var known = ReadFields(storedMeta, SourceTextsKey);
        var result = new Dictionary<ReviewedText, string>();
        foreach (var field in approved)
        {
            var text = brought(field);
            if (text is not null && !string.Equals(text, stored(field), StringComparison.Ordinal))
            {
                if (DiscoveryTextSanitizer.SanitizeText(text, DiscoveryTextSanitizer.MaxDescriptionRunes, allowNewlinesAndTabs: true) is { Length: > 0 } clean)
                {
                    result[field] = clean;
                }
            }
            else if (!statesTexts && known.TryGetValue(field, out var before))
            {
                result[field] = before;
            }
        }

        return result;
    }

    private static TableColumn? Find(TableMetadata table, string column) =>
        table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, column, StringComparison.OrdinalIgnoreCase));

    /// <summary>The record of an approval; the text a source brought for the field before is settled by it.</summary>
    private static Dictionary<string, string> Marked(IReadOnlyDictionary<string, string>? meta, ReviewedTextEdit edit)
    {
        var sourceTexts = ReadFields(meta, SourceTextsKey);
        sourceTexts.Remove(edit.Field);
        return Recorded(meta, new Dictionary<ReviewedText, string>(Origins(meta)) { [edit.Field] = edit.Origin }, sourceTexts);
    }

    private static Dictionary<string, string> Recorded(IReadOnlyDictionary<string, string>? meta, Dictionary<ReviewedText, string> approved, Dictionary<ReviewedText, string> sourceTexts)
    {
        var result = new Dictionary<string, string>(meta ?? new Dictionary<string, string>(), StringComparer.OrdinalIgnoreCase);
        Set(MarkerKey, approved);
        Set(SourceTextsKey, sourceTexts.Where(t => approved.ContainsKey(t.Key)).ToDictionary());
        return result;

        void Set(string key, Dictionary<ReviewedText, string> fields)
        {
            result.Remove(key);
            if (fields.Count > 0)
            {
                result[key] = JsonSerializer.Serialize(fields.OrderBy(f => f.Key).ToDictionary(f => f.Key.ToString(), f => f.Value));
            }
        }
    }

    private static Dictionary<string, string> With(IReadOnlyDictionary<string, string>? meta, string key, string value) =>
        new(meta ?? new Dictionary<string, string>(), StringComparer.OrdinalIgnoreCase) { [key] = value };

    /// <summary>
    /// True for a column meta key this class owns: the records, and the search terms and glossary terms when they were approved. The catalog merge keeps them, so a manifest
    /// that does not name them has not dropped them.
    /// </summary>
    public static bool IsRecordKey(IReadOnlyDictionary<string, string> meta, string key) =>
        key.Equals(MarkerKey, StringComparison.OrdinalIgnoreCase) || key.Equals(SourceTextsKey, StringComparison.OrdinalIgnoreCase)
        || (key.Equals(ColumnTermsKey, StringComparison.OrdinalIgnoreCase) && Origins(meta).ContainsKey(ReviewedText.SearchTerms))
        || (key.Equals(BindingKey(ReviewedText.Terms), StringComparison.OrdinalIgnoreCase) && Origins(meta).ContainsKey(ReviewedText.Terms));

    /// <summary>A write for a table that is not stored. Nothing of it was approved, so a record of an approval it brings is dropped.</summary>
    internal static TableMetadata WithoutRecords(TableMetadata incoming)
    {
        ArgumentNullException.ThrowIfNull(incoming);
        if (HasRecord(incoming.Table.SourceMeta))
        {
            incoming = incoming with { Table = incoming.Table with { SourceMeta = Without(incoming.Table.SourceMeta!) } };
        }

        return incoming.Columns.Any(c => HasRecord(c.Meta))
            ? incoming with { Columns = [.. incoming.Columns.Select(c => HasRecord(c.Meta) ? Copy(c, c.DisplayName, c.Description, Without(c.Meta) ?? []) : c)] }
            : incoming;
    }

    /// <summary>The keys only an approval writes. The stored metadata is read without letter case, so they are recognized the same way.</summary>
    private static readonly HashSet<string> ReservedKeys = new([MarkerKey, SourceTextsKey, .. Bindings.Select(BindingKey)], StringComparer.OrdinalIgnoreCase);

    private static bool HasRecord(IReadOnlyDictionary<string, string>? meta) => meta is { Count: > 0 } && meta.Keys.Any(ReservedKeys.Contains);

    private static Dictionary<string, string>? Without(IReadOnlyDictionary<string, string> meta)
    {
        var copy = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in meta.Where(m => !ReservedKeys.Contains(m.Key)))
        {
            copy[key] = value;
        }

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
