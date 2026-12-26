namespace Autheris.Application.Sql.Services;

using System;
using System.Data.Common;
using Autheris.Application.Sql;
using Autheris.Application.Common.Quota;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Usage;

/// <summary>
/// What a single-source read statement consumed, collected while it runs and reported once when it completed successfully:
/// the rows handed to the caller, the source statistics and the admitted cost. Reported to <see cref="GovernedSqlQueryRequest.OnStatementRead"/>.
/// </summary>
internal sealed class StatementReadTracker(GovernedSqlQueryRequest request)
{
    private Func<long>? _delivered;
    private SourceExecutionStats _source;

    /// <summary>
    /// The reader that counts the rows handed to the caller: the limited reader, or a pass-through counter when the usage facts are
    /// wanted. Null when nothing is counted.
    /// </summary>
    public RowLimitedDataReader? Measure(DbDataReader reader, RowLimitedDataReader? limited) =>
        Counted(limited ?? (request.OnStatementRead is null ? null : new RowLimitedDataReader(reader, 0)));

    private RowLimitedDataReader? Counted(RowLimitedDataReader? counter)
    {
        _delivered = counter is null ? null : () => counter.DeliveredRows;
        return counter;
    }

    /// <summary>Counts the rows a window of a paged or cached result hands to the caller, instead of the whole result behind it.</summary>
    internal void Count(CachedResultDataReader? window)
    {
        if (window is not null)
        {
            _delivered = request.OnStatementRead is null ? null : () => window.DeliveredRows;
        }
    }

    public void SourceStats(SourceExecutionStats? stats)
    {
        if (stats is not { } value)
        {
            return;
        }

        _source = value;
        request.OnSourceStats?.Invoke(value);
    }

    /// <summary>Reports the statement; nothing is reported for a write or for a failed read that delivered no row (an aborted stream reports what it delivered).</summary>
    public void Complete(GovernedRewrite rewrite, string dataSource, QueryCostAdmission? admission, bool failed, bool isWrite)
    {
        // A write has no usage fact, but the tables it reads from are read.
        foreach (var table in isWrite && !failed ? StatementTableFacts.TablesOf(rewrite, dataSource) : [])
        {
            Autheris.Application.Policy.Protection.ProtectionClassReads.CountRead(table.Table, table.Grants);
        }

        if (isWrite || request.OnStatementRead is not { } callback || rewrite.AccessedTables.Count == 0 || (failed && (_delivered?.Invoke() ?? 0) == 0))
        {
            return;
        }

        callback(new StatementReadOutcome(
            StatementTableFacts.TablesOf(rewrite, dataSource),
            _delivered?.Invoke() ?? 0,
            _delivered is not null,
            admission?.ReservedCost ?? 0,
            _source));
    }
}
