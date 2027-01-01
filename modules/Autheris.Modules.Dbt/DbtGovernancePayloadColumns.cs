namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Application.DataSources;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The columns of one table entry of a governance import payload. Names match the catalog case-insensitively (like the manifest sync); a
/// payload column that carries protection and matches no column of the table rejects the import instead of being dropped.
/// </summary>
internal static class DbtGovernancePayloadColumns
{
    internal static Dictionary<string, JsonElement> Read(JsonElement item, TableIdentifier tableId, List<string> rejections)
    {
        var payloadColumns = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        if (item.TryGetProperty("columns", out var element))
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                foreach (var payloadColumn in element.EnumerateObject())
                {
                    payloadColumns.TryAdd(payloadColumn.Name, payloadColumn.Value);
                }
            }
            else if (element.ValueKind != JsonValueKind.Null)
            {
                rejections.Add($"Table '{tableId}': 'columns' must be an object.");
            }
        }

        return payloadColumns;
    }

    /// <summary>
    /// Reports the payload columns the table does not have. One without a declared protection (nothing said, "no rule" or a low sensitivity) is
    /// ignored with a warning: there is nothing that could get lost. For one with protection the
    /// source is asked: a column it knows is missing only until the next manifest sync, which a dry run takes as given (the returned table
    /// then carries it the way the sync adds it, so the rest of the entry is checked against it). A table that Autheris has granted in Unity
    /// Catalog gets no such column from a sync that knows no protection for it, and the grant shows the column: the import itself registers it,
    /// in the same write as its protection. Everything else rejects the import.
    /// </summary>
    internal static async Task<TableMetadata> ReconcileAsync(
        Dictionary<string, JsonElement> payloadColumns,
        TableMetadata table,
        ISourceColumnProbe probe,
        DbtGovernanceColumnReport report,
        bool dryRun,
        List<string> rejections,
        List<string> warnings,
        CancellationToken ct)
    {
        var tableId = table.Identifier;
        var missing = DbtNewColumns.Missing(table, payloadColumns.Keys);
        var protects = missing.Where(name => IsProtected(payloadColumns[name])).ToList();
        foreach (var name in missing.Except(protects, StringComparer.OrdinalIgnoreCase))
        {
            warnings.Add($"Column '{tableId}.{name}' does not match a column of the table and was ignored.");
        }

        if (protects.Count == 0)
        {
            return table;
        }

        var answers = await DbtColumnAnswers.AskAsync(probe, table, protects, static _ => true, report.Run, ct).ConfigureAwait(false);
        var awaited = new List<TableColumn>();
        foreach (var name in protects)
        {
            var column = $"Column '{tableId}.{DbtIdentifierSanitizer.ForLog(name)}'";
            var answer = answers.For(name);
            string code;
            if (answers.IsGranted && answer.Known.Contains(name) && DbtCatalogTableFactory.IsValidCatalogIdentifier(name) &&
                     table.Columns.Count + awaited.Count < DbtCatalogTableFactory.MaxColumnsPerTable)
            {
                code = DbtUnknownColumnCodes.Registered;
                awaited.Add(Column(table, name, payloadColumns[name]));
                warnings.Add($"{column}: registered with its declared protection{(CatalogDefaultColumnType.IsDefault(awaited[^1]) ? " and the type 'string', because the entry names no data_type; the next manifest sync that names one replaces it" : string.Empty)}; the Unity Catalog grants of Autheris on the table are withdrawn ({code}).");
            }
            else if (!answers.IsGranted && answer.Known.Contains(name) && DbtCatalogTableFactory.IsValidCatalogIdentifier(name))
            {
                code = DbtUnknownColumnCodes.AwaitsSync;
                if (dryRun)
                {
                    awaited.Add(Column(table, name, payloadColumns[name]));
                    warnings.Add($"{column}: not in the catalog yet; the next manifest sync that declares it adds it ({code}).");
                }
                else
                {
                    rejections.Add($"{column}: the source has the column, but the catalog does not yet; run the manifest sync that declares it first ({code}).");
                }
            }
            else if (answer.Status == SourceColumnProbeStatus.Delegated)
            {
                code = DbtUnknownColumnCodes.NotSynced;
                rejections.Add($"{column}: the table has no such column in the catalog and gets none, because its source protects it itself, so its declared protection cannot be applied ({code}).");
            }
            else if (answer.Status == SourceColumnProbeStatus.Answered && !answer.Refused.Contains(name))
            {
                code = DbtUnknownColumnCodes.Unknown;
                rejections.Add($"{column}: the table has no such column, so its declared protection cannot be applied ({code}).");
            }
            else
            {
                code = DbtUnknownColumnCodes.Unverified;
                rejections.Add($"{column}: the table has no such column in the catalog and {Obstacle(answer, name)}, so its declared protection cannot be applied ({code}).");
            }

            report.AddUnknown(new DbtUnknownColumn(tableId.ToString(), DbtIdentifierSanitizer.ForLog(name), code));
        }

        return DbtNewColumns.With(table, awaited);
    }

    /// <summary>A column the import registers itself; its type is the <c>data_type</c> of the entry.</summary>
    private static TableColumn Column(TableMetadata table, string name, JsonElement payload)
    {
        var type = payload.TryGetProperty("data_type", out var declared) && declared.ValueKind == JsonValueKind.String ? declared.GetString() : null;
        type = string.IsNullOrWhiteSpace(type) || type.Trim().Length > DbtNewColumns.MaxDataTypeLength ? null : type;
        return DbtCatalogTableFactory.BuildColumn(
            table.Table, new DbtColumnDefinition(name, type, null, [], new Dictionary<string, string>()), role: null, markDefaultType: true);
    }

    private static string Obstacle(SourceColumnProbeResult answer, string name) =>
        answer.Refused.Contains(name) || answer.Status == SourceColumnProbeStatus.Refused ? "its source refused the question (no such table, or no permission on the table or the column)"
        : answer.Status switch
        {
            SourceColumnProbeStatus.LimitReached => "the import has used up its questions to the sources (import fewer unknown columns at once)",
            SourceColumnProbeStatus.TimedOut => "its source did not answer in time",
            SourceColumnProbeStatus.NotSql => "it is not read through a SQL connection",
            _ => "its source could not be reached"
        };

    /// <summary>
    /// Whether the entry declares a mask or a sensitivity from Confidential; what the import reads as "no rule" and a low sensitivity protect
    /// nothing. A value of another type counts as a protection, so it is never lost in silence.
    /// </summary>
    private static bool IsProtected(JsonElement value) =>
        value.ValueKind == JsonValueKind.Object &&
        ((Declares(value, "masking_rule") && !IsNoRule(value.GetProperty("masking_rule"))) ||
         (Declares(value, "sensitivity") &&
          (value.GetProperty("sensitivity") is not { ValueKind: JsonValueKind.String } sensitivity || DbtManifestRatchet.ClassifySensitivityRank(sensitivity.GetString()) >= 3)));

    /// <summary>The values of <c>masking_rule</c> that the import reads as "no rule", next to null and blank.</summary>
    internal static bool IsNoRule(JsonElement rule) =>
        rule.ValueKind == JsonValueKind.False ||
        (rule.ValueKind == JsonValueKind.String && rule.GetString()?.Trim().ToUpperInvariant() is "NONE" or "NULL" or "FALSE");

    /// <summary>A property that is null or blank declares nothing, like one that is not there.</summary>
    private static bool Declares(JsonElement value, string property) =>
        value.TryGetProperty(property, out var declared) &&
        declared.ValueKind != JsonValueKind.Null &&
        (declared.ValueKind != JsonValueKind.String || !string.IsNullOrWhiteSpace(declared.GetString()));
}

/// <summary>What a governance import did with columns the catalog did not have or nobody had decided about, over all its tables.</summary>
internal sealed class DbtGovernanceColumnReport
{
    private const int MaxReported = 500;
    private readonly List<DbtUnknownColumn> _unknown = [];
    private readonly List<DbtReleasedColumn> _released = [];
    private readonly HashSet<TableIdentifier> _tables = [];
    private int _releasedTotal;

    public SourceColumnProbeRun Run { get; } = new();

    /// <summary>
    /// Whether the file has named the table before, which refuses it: every entry is checked against the stored table and written as a whole,
    /// so a second one would undo the first.
    /// </summary>
    public bool IsRepeated(TableIdentifier table, List<string> rejections)
    {
        if (_tables.Add(table))
        {
            return false;
        }

        rejections.Add($"Table '{table}' is named more than once; put everything about a table into one entry.");
        return true;
    }

    public void AddUnknown(DbtUnknownColumn column)
    {
        if (_unknown.Count < MaxReported)
        {
            _unknown.Add(column);
        }
    }

    public void AddReleased(TableIdentifier table, IReadOnlyList<string> columns)
    {
        _releasedTotal += columns.Count;
        _released.AddRange(columns.Take(MaxReported - _released.Count).Select(c => new DbtReleasedColumn(table.ToString(), c)));
    }

    /// <summary><paramref name="result"/> with the columns; a refused import released none.</summary>
    public DbtGovernanceSyncResult In(DbtGovernanceSyncResult result, bool refused = false) => refused
        ? result with { UnknownColumns = _unknown }
        : result with { UnknownColumns = _unknown, ReleasedColumns = _released, ReleasedColumnsCount = _releasedTotal };
}
