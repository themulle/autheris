using System.Collections.Concurrent;
using System.Data;
using System.Data.Common;
using System.Diagnostics.Metrics;
using System.Net.Sockets;
using Autheris.Domain.Diagnostics;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Persistence;

/// <summary>Why a SQL Server connection was removed from its pool (closed set; used as a metric tag).</summary>
internal static class SourceConnectionEvictionReasons
{
    /// <summary>SqlClient reported a fatal class (20 or higher), or a severe error (number 0, class 11 or higher) on a connection that is no longer open.</summary>
    public const string SevereError = "severe_error";

    /// <summary>The command timed out (number -2) and the connection is no longer open.</summary>
    public const string Timeout = "timeout";

    /// <summary>A transport or session error, or the connection is no longer open.</summary>
    public const string ConnectionBroken = "connection_broken";

    /// <summary>The session failed the pin-and-verify commands run on every rental (for example a session a cancelled command left unusable).</summary>
    public const string ProbeFailed = "probe_failed";

    /// <summary>Managed NTLM could not build the SSPI token while opening the connection (SqlClient <c>GenClientContext</c>).</summary>
    public const string SspiFailed = "sspi_failed";
}

/// <summary>
/// Decides whether a SQL Server error must clear the connection's pool right away: a transport or session error, a fatal class (20 or
/// higher), or any error on a connection that is no longer open. A cancelled or timed-out command and the generic "A severe error occurred
/// on the current command" (number 0, class 11) on a session that is still open do not clear the pool: client aborts and statement
/// deadlines are routine, and clearing the pool would force every caller of the source to log in again. Such a session can still be
/// unusable; the pin-and-verify commands the factory runs on every rental detect that, clear the pool and retry the rental once.
/// </summary>
internal static class SqlServerConnectionFailureClassifier
{
    // transport and session errors: -1/2/53 connect, 64/121/10053/10054/10060/10061 network, 232/233 pipe, 596 session killed.
    // 3980 (batch aborted by an attention) is a cancellation: left to the rental probe like a timeout.
    private static readonly HashSet<int> BrokenNumbers = [-1, 2, 53, 64, 121, 232, 233, 596, 10053, 10054, 10060, 10061];

    private const int TimeoutNumber = -2;

    /// <summary>The eviction reason of <paramref name="error"/> on a connection now in <paramref name="state"/>, or null to keep it pooled.</summary>
    public static string? Classify(Exception? error, ConnectionState state)
    {
        var depth = 0;
        for (var current = error; current is not null && depth++ < 16; current = current.InnerException)
        {
            switch (current)
            {
                case SqlException sql:
                    var open = state == ConnectionState.Open;
                    if (sql.Class >= 20)
                    {
                        return SourceConnectionEvictionReasons.SevereError;
                    }

                    if (BrokenNumbers.Contains(sql.Number))
                    {
                        return SourceConnectionEvictionReasons.ConnectionBroken;
                    }

                    if (sql.Number == TimeoutNumber)
                    {
                        return open ? null : SourceConnectionEvictionReasons.Timeout;
                    }

                    if (sql.Number == 0 && sql.Class >= 11)
                    {
                        return open ? null : SourceConnectionEvictionReasons.SevereError;
                    }

                    if (!open)
                    {
                        return SourceConnectionEvictionReasons.ConnectionBroken;
                    }

                    break;
                case IOException or SocketException:
                    return SourceConnectionEvictionReasons.ConnectionBroken;
            }
        }

        return null;
    }
}

/// <summary>Removes a driver connection's pool (test seam over <see cref="SqlConnection.ClearPool(SqlConnection)"/>).</summary>
internal interface ISourcePoolEvictor
{
    void ClearPool(DbConnection driverConnection);
}

/// <summary>
/// <see cref="SqlConnection.ClearPool(SqlConnection)"/>: idle connections of the pool are closed, connections in use (including the
/// failing one) are discarded instead of being returned when they are closed. The next rental opens a new session.
/// </summary>
internal sealed class SqlClientPoolEvictor : ISourcePoolEvictor
{
    public static readonly SqlClientPoolEvictor Instance = new();

    public void ClearPool(DbConnection driverConnection)
    {
        if (driverConnection is SqlConnection sql)
        {
            SqlConnection.ClearPool(sql);
        }
    }
}

/// <summary>
/// Data sources whose connections were evicted recently (process-wide singleton). The readiness check reports them as degraded.
/// </summary>
public sealed class SourceConnectionFailureTracker
{
    private readonly ConcurrentDictionary<string, long> _lastEviction = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, long> _lastPoolClear = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeProvider _time;

    public SourceConnectionFailureTracker(TimeProvider? timeProvider = null)
    {
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Records an eviction of a connection of <paramref name="dataSource"/>.</summary>
    public void RecordEviction(string dataSource)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataSource);
        _lastEviction[dataSource] = _time.GetTimestamp();
    }

    /// <summary>True when a connection of <paramref name="dataSource"/> was evicted within <paramref name="window"/>.</summary>
    public bool EvictedWithin(string dataSource, TimeSpan window) =>
        _lastEviction.TryGetValue(dataSource, out var at) && _time.GetElapsedTime(at, _time.GetTimestamp()) < window;

    /// <summary>The timestamp (<see cref="TimeProvider.GetTimestamp"/>) of the last eviction, or null.</summary>
    public long? LastEviction(string dataSource) => _lastEviction.TryGetValue(dataSource, out var at) ? at : null;

    /// <summary>
    /// Claims the right to clear the pool of <paramref name="dataSource"/>: false when it was cleared less than <paramref name="interval"/>
    /// ago, so a burst of failures (or one caller who keeps failing statements) clears the pool at most once per interval.
    /// </summary>
    public bool TryClaimPoolClear(string dataSource, TimeSpan interval)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataSource);
        var now = _time.GetTimestamp();
        while (true)
        {
            if (!_lastPoolClear.TryGetValue(dataSource, out var last))
            {
                if (_lastPoolClear.TryAdd(dataSource, now))
                {
                    return true;
                }

                continue;
            }

            if (_time.GetElapsedTime(last, now) < interval)
            {
                return false;
            }

            if (_lastPoolClear.TryUpdate(dataSource, now, last))
            {
                return true;
            }
        }
    }
}

/// <summary>
/// Per-connection recovery of a SQL Server source connection: the first failure that leaves the session unusable clears the
/// connection's pool, so the session is never handed out again. A data source's pool is cleared at most once per
/// <see cref="PoolClearInterval"/>; a later eviction within the interval is counted as suppressed. Logs and counts the eviction with the
/// configured source name, the reason and the error number, class and state only (never the message, host or connection string).
/// </summary>
internal sealed class SqlServerConnectionRecovery
{
    public const string EvictionCounterName = "autheris.datasource.connection.evictions";

    public const string SuppressedEvictionCounterName = "autheris.datasource.connection.evictions.suppressed";

    /// <summary>Minimum time between two pool clears of one data source.</summary>
    public static readonly TimeSpan PoolClearInterval = TimeSpan.FromSeconds(5);

    private const string UnnamedSource = "unnamed";

    private static readonly Counter<long> Evictions = GatewayDiagnostics.Meter.CreateCounter<long>(
        EvictionCounterName,
        description: "SQL Server source connections removed from the pool after an error that leaves the session unusable");

    private static readonly Counter<long> SuppressedEvictions = GatewayDiagnostics.Meter.CreateCounter<long>(
        SuppressedEvictionCounterName,
        description: "SQL Server source pool clears skipped because the pool of the data source was cleared within the minimum interval");

    private readonly string _dataSource;
    private readonly bool _named;
    private readonly ISourcePoolEvictor _evictor;
    private readonly SourceConnectionFailureTracker? _tracker;
    private readonly ILogger? _logger;
    private int _evicted;

    public SqlServerConnectionRecovery(string? dataSource, ISourcePoolEvictor? evictor, SourceConnectionFailureTracker? tracker, ILogger? logger)
    {
        _named = !string.IsNullOrWhiteSpace(dataSource);
        _dataSource = _named ? dataSource! : UnnamedSource;
        _evictor = evictor ?? SqlClientPoolEvictor.Instance;
        _tracker = tracker;
        _logger = logger;
    }

    /// <summary>Whether this connection was evicted (its pool cleared, or the clear suppressed by the interval).</summary>
    public bool Evicted => Volatile.Read(ref _evicted) != 0;

    /// <summary>
    /// Observes a failure of a command or reader on <paramref name="driverConnection"/>. Never throws: the caller rethrows the original
    /// exception unchanged.
    /// </summary>
    public void Observe(DbConnection driverConnection, Exception error)
    {
        var state = StateOf(driverConnection);
        if (SqlServerConnectionFailureClassifier.Classify(error, state) is { } reason)
        {
            Evict(driverConnection, error, reason, state);
        }
    }

    /// <summary>
    /// Observes a failure of the pin-and-verify commands run on a fresh rental: the session must not be handed out again, whatever the
    /// error. Never throws.
    /// </summary>
    public void ObserveFailedProbe(DbConnection driverConnection, Exception error)
    {
        var state = StateOf(driverConnection);
        Evict(driverConnection, error, SqlServerConnectionFailureClassifier.Classify(error, state) ?? SourceConnectionEvictionReasons.ProbeFailed, state);
    }

    /// <summary>
    /// Observes a managed NTLM SSPI failure while opening <paramref name="driverConnection"/>: the pool of the connection is cleared
    /// (rate-limited like every eviction). Returns true when this call cleared the pool, so the caller can also drop the shared provider of
    /// that pool and the next open starts from a fresh pool and provider. Never throws and never retries the login.
    /// </summary>
    public bool ObserveSspiFailure(DbConnection driverConnection, Exception error) =>
        Evict(driverConnection, error, SourceConnectionEvictionReasons.SspiFailed, StateOf(driverConnection));

    private bool Evict(DbConnection driverConnection, Exception error, string reason, ConnectionState state)
    {
        if (Interlocked.Exchange(ref _evicted, 1) != 0)
        {
            return false;
        }

        // the interval is per named source; an unnamed connection cannot be told apart from another source and is never suppressed
        if (_tracker is not null && _named && !_tracker.TryClaimPoolClear(_dataSource, PoolClearInterval))
        {
            SuppressedEvictions.Add(1,
                new KeyValuePair<string, object?>("data_source", _dataSource),
                new KeyValuePair<string, object?>("reason", reason));
            _logger?.LogDebug("Clearing the SQL Server pool of data source {DataSource} ({Reason}) was skipped: it was cleared less than {IntervalSeconds} s ago.",
                _dataSource, reason, PoolClearInterval.TotalSeconds);
            return false;
        }

        var sql = FindSqlException(error);
        try
        {
            _evictor.ClearPool(driverConnection);
        }
        catch (Exception ex)
        {
            // best effort: the original error is rethrown by the caller either way
            _logger?.LogWarning("Clearing the SQL Server pool of data source {DataSource} failed ({ExceptionType}).", _dataSource, ex.GetType().Name);
        }

        _tracker?.RecordEviction(_dataSource);
        Evictions.Add(1,
            new KeyValuePair<string, object?>("data_source", _dataSource),
            new KeyValuePair<string, object?>("reason", reason));
        _logger?.LogWarning(
            "SQL Server connection of data source {DataSource} removed from the pool ({Reason}); the pool was cleared so the session is not reused. ErrorType={ErrorType} ErrorNumber={ErrorNumber} ErrorSeverityClass={ErrorSeverityClass} ErrorState={ErrorState} ConnectionState={ConnectionState} ClientConnectionId={ClientConnectionId}",
            _dataSource, reason, (sql ?? error).GetType().Name, sql?.Number, sql?.Class, sql?.State, state, sql?.ClientConnectionId);
        return true;
    }

    private static ConnectionState StateOf(DbConnection driverConnection)
    {
        try
        {
            return driverConnection.State;
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
        {
            return ConnectionState.Broken;
        }
    }

    private static SqlException? FindSqlException(Exception error)
    {
        var depth = 0;
        for (var current = error; current is not null && depth++ < 16; current = current.InnerException)
        {
            if (current is SqlException sql)
            {
                return sql;
            }
        }

        return null;
    }
}
