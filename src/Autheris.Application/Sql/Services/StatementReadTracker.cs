namespace Autheris.Application.Sql.Services;

using System.Data.Common;
using Autheris.Application.Sql;
using Autheris.Application.Common.Quota;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Usage;

/// <summary>
/// What a single-source read statement consumed, collected while it runs and reported once when it completed successfully:
/// the rows handed to the caller, the source statistics and the admitted cost. Reported to <see cref="GovernedSqlQueryRequest.OnStatementRead"/>.
/// </summary>
internal sealed class StatementReadTracker(GovernedSqlQueryRequest request)
{
    private RowLimitedDataReader? _counter;
    private long _servedRows = -1;
    private SourceExecutionStats _source;

    /// <summary>
    /// The reader that counts the rows handed to the caller: the limited reader, or a pass-through counter when the usage facts are
    /// wanted. Null when nothing is counted.
    /// </summary>
    public RowLimitedDataReader? Measure(DbDataReader reader, RowLimitedDataReader? limited) =>
        _counter = limited ?? (request.OnStatementRead is null ? null : new RowLimitedDataReader(reader, 0));

    /// <summary>The rows a result served from the cache delivered.</summary>
    public void CacheServed(long rows) => _servedRows = rows;

    public void SourceStats(SourceExecutionStats? stats)
    {
        if (stats is not { } value)
        {
            return;
        }

        _source = value;
        request.OnSourceStats?.Invoke(value);
    }

    /// <summary>Reports the statement; nothing is reported for a failed or aborted read or for a write.</summary>
    public void Complete(GovernedRewrite rewrite, string dataSource, QueryCostAdmission? admission, bool failedOrWrite)
    {
        if (failedOrWrite || request.OnStatementRead is not { } callback || rewrite.AccessedTables.Count == 0)
        {
            return;
        }

        bool measured = _counter is not null || _servedRows >= 0;
        callback(new StatementReadOutcome(
            StatementTableFacts.TablesOf(rewrite, dataSource),
            measured ? _counter?.DeliveredRows ?? _servedRows : 0,
            measured,
            admission?.ReservedCost ?? 0,
            _source));
    }
}
