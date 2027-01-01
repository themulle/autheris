namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The columns of one sync run that the manifest declares and an existing catalog table does not have. A column is added when its source
/// knows it, always together with the mask of an undecided column (<see cref="MaskingRule.ForUndecidedColumn"/>) in the same catalog write;
/// every other one is reported with a fixed reason. With <paramref name="add"/> false none is added and no source is asked.
/// </summary>
internal sealed class DbtNewColumns(ISourceColumnProbe probe, bool add = true)
{
    private const int MaxReported = 500;
    private const int MaxAddedPerRun = 10_000;
    private const int MaxDataTypeLength = 256;

    private readonly SourceColumnProbeRun _run = new();
    private readonly List<DbtSyncAddedColumn> _added = [];
    private readonly List<DbtSyncSkippedColumn> _skipped = [];
    private int _addedTotal;
    private int _skippedTotal;

    /// <summary><paramref name="table"/> with the new columns of <paramref name="model"/>; the same instance when there are none.</summary>
    public async Task<TableMetadata> AddAsync(
        TableMetadata table, DbtModelDefinition model, IReadOnlyDictionary<string, MetricViewColumnRole?> roles, CancellationToken ct)
    {
        var missing = Missing(table, model.Columns.Values.Select(static c => c.Name)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var declared = model.Columns.Values.Where(c => missing.Remove(c.Name)).ToList();
        if (declared.Count == 0)
        {
            return table;
        }

        var candidates = new List<DbtColumnDefinition>(declared.Count);
        var fits = table.Columns.Count + declared.Count <= DbtCatalogTableFactory.MaxColumnsPerTable && _addedTotal + declared.Count <= MaxAddedPerRun;
        foreach (var column in declared)
        {
            var reason = !add ? DbtSyncSkipReasons.NotRequested
                : !DbtCatalogTableFactory.IsValidCatalogIdentifier(column.Name) ? DbtSyncSkipReasons.InvalidIdentifier
                : column.DataType?.Trim().Length > MaxDataTypeLength ? DbtSyncSkipReasons.InvalidDataType
                : !fits ? DbtSyncSkipReasons.ColumnLimit
                : null;
            if (reason is null)
            {
                candidates.Add(column);
            }
            else
            {
                Skip(table, column.Name, reason);
            }
        }

        if (candidates.Count == 0)
        {
            return table;
        }

        var answer = await probe.ProbeAsync(table, candidates.ConvertAll(static c => c.Name), _run, ct).ConfigureAwait(false);
        var columns = new List<TableColumn>();
        foreach (var column in candidates)
        {
            if (!answer.Known.Contains(column.Name))
            {
                Skip(table, column.Name, answer.Refused.Contains(column.Name) ? DbtSyncSkipReasons.SourceRefused : answer.Status switch
                {
                    SourceColumnProbeStatus.Answered => DbtSyncSkipReasons.ColumnNotInSource,
                    SourceColumnProbeStatus.NotSql => DbtSyncSkipReasons.DataSourceNotSql,
                    SourceColumnProbeStatus.Refused => DbtSyncSkipReasons.SourceRefused,
                    SourceColumnProbeStatus.TimedOut => DbtSyncSkipReasons.SourceTimeout,
                    SourceColumnProbeStatus.LimitReached => DbtSyncSkipReasons.QuestionLimit,
                    SourceColumnProbeStatus.Delegated => DbtSyncSkipReasons.DelegatedSource,
                    SourceColumnProbeStatus.GrantedInUnityCatalog => DbtSyncSkipReasons.UnityCatalogGrant,
                    _ => DbtSyncSkipReasons.SourceUnavailable
                });
                continue;
            }

            var role = table.Table.ObjectKind == DiscoveryObjectKind.MetricView ? roles.GetValueOrDefault(column.Name) : null;
            var added = DbtCatalogTableFactory.BuildColumn(table.Table, column, role);
            columns.Add(added);
            _addedTotal++;
            if (_added.Count < MaxReported)
            {
                _added.Add(new DbtSyncAddedColumn(DbtIdentifierSanitizer.ForLog(table.Identifier.ToString()), added.ColumnName, DbtIdentifierSanitizer.ForLog(added.DataType)));
            }
        }

        return With(table, columns);
    }

    /// <summary><paramref name="result"/> with the added and the skipped columns of the run.</summary>
    public DbtSyncResult Report(DbtSyncResult result) => result with
    {
        AddedColumnsCount = _addedTotal,
        AddedColumns = _added,
        AddedColumnsTruncated = _addedTotal > _added.Count,
        SkippedColumnsCount = _skippedTotal,
        SkippedColumns = _skipped,
        SkippedColumnsTruncated = _skippedTotal > _skipped.Count,
        Warnings = _skippedTotal == 0
            ? result.Warnings
            : [.. result.Warnings, $"{_skippedTotal} column(s) of the manifest are not in the catalog and were not added; see skippedColumns."]
    };

    /// <summary>The names the table has no column for, compared without regard to case, each once.</summary>
    internal static List<string> Missing(TableMetadata table, IEnumerable<string> names)
    {
        var seen = table.Columns.Select(static c => c.ColumnName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return names.Where(seen.Add).ToList();
    }

    /// <summary><paramref name="table"/> with <paramref name="columns"/> appended, each under the mask of an undecided column.</summary>
    internal static TableMetadata With(TableMetadata table, IReadOnlyList<TableColumn> columns)
    {
        if (columns.Count == 0)
        {
            return table;
        }

        var rules = new Dictionary<string, MaskingRule>(table.ColumnMaskingRules, StringComparer.OrdinalIgnoreCase);
        foreach (var column in columns)
        {
            rules[column.ColumnName] = MaskingRule.ForUndecidedColumn() with { TableColumnId = column.Id };
        }

        return table with { Columns = [.. table.Columns, .. columns], ColumnMaskingRules = rules };
    }

    private void Skip(TableMetadata table, string column, string reason)
    {
        _skippedTotal++;
        if (_skipped.Count < MaxReported)
        {
            _skipped.Add(new DbtSyncSkippedColumn(DbtIdentifierSanitizer.ForLog(table.Identifier.ToString()), DbtIdentifierSanitizer.ForLog(column), reason));
        }
    }
}
