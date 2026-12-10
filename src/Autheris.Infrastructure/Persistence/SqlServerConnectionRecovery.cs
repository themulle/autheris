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
    /// <summary>SqlClient reported a severe error (number 0, class 11 or higher, also "Operation cancelled by user") or a fatal class (20 or higher).</summary>
    public const string SevereError = "severe_error";

    /// <summary>The command timed out (number -2); the attention may not have been acknowledged.</summary>
    public const string Timeout = "timeout";

    /// <summary>A transport or session error, or the connection is no longer open.</summary>
    public const string ConnectionBroken = "connection_broken";
}

/// <summary>
/// Decides whether a SQL Server error leaves the session unusable, so the connection must not go back to the pool. SqlClient itself only
/// discards a connection after a fatal error (class 20 or higher); a cancelled or timed-out command and the generic "A severe error
/// occurred on the current command" (number 0, class 11) keep the session in the pool, where it can fail every later statement.
/// </summary>
internal static class SqlServerConnectionFailureClassifier
{
    // transport and session errors: -1/2/53 connect, 64/121/10053/10054/10060/10061 network, 232/233 pipe, 596 session killed,
    // 3980 batch aborted (attention or another request on the same session).
    private static readonly HashSet<int> BrokenNumbers = [-1, 2, 53, 64, 121, 232, 233, 596, 3980, 10053, 10054, 10060, 10061];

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
                    if (sql.Number == TimeoutNumber)
                    {
                        return SourceConnectionEvictionReasons.Timeout;
                    }

                    if (sql.Class >= 20 || (sql.Number == 0 && sql.Class >= 11))
                    {
                        return SourceConnectionEvictionReasons.SevereError;
                    }

                    if (BrokenNumbers.Contains(sql.Number) || state != ConnectionState.Open)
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
}

/// <summary>
/// Per-connection recovery of a SQL Server source connection: the first failure that leaves the session unusable clears the
/// connection's pool, so the session is never handed out again. Logs and counts the eviction with the configured source name, the
/// reason and the error number, class and state only (never the message, host or connection string).
/// </summary>
internal sealed class SqlServerConnectionRecovery
{
    public const string EvictionCounterName = "autheris.datasource.connection.evictions";

    private const string UnnamedSource = "unnamed";

    private static readonly Counter<long> Evictions = GatewayDiagnostics.Meter.CreateCounter<long>(
        EvictionCounterName,
        description: "SQL Server source connections removed from the pool after an error that leaves the session unusable");

    private readonly string _dataSource;
    private readonly ISourcePoolEvictor _evictor;
    private readonly SourceConnectionFailureTracker? _tracker;
    private readonly ILogger? _logger;
    private int _evicted;

    public SqlServerConnectionRecovery(string? dataSource, ISourcePoolEvictor? evictor, SourceConnectionFailureTracker? tracker, ILogger? logger)
    {
        _dataSource = string.IsNullOrWhiteSpace(dataSource) ? UnnamedSource : dataSource;
        _evictor = evictor ?? SqlClientPoolEvictor.Instance;
        _tracker = tracker;
        _logger = logger;
    }

    /// <summary>Whether this connection was evicted.</summary>
    public bool Evicted => Volatile.Read(ref _evicted) != 0;

    /// <summary>
    /// Observes a failure of a command or reader on <paramref name="driverConnection"/>. Never throws: the caller rethrows the original
    /// exception unchanged.
    /// </summary>
    public void Observe(DbConnection driverConnection, Exception error)
    {
        ConnectionState state;
        try
        {
            state = driverConnection.State;
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
        {
            state = ConnectionState.Broken;
        }

        var reason = SqlServerConnectionFailureClassifier.Classify(error, state);
        if (reason is null || Interlocked.Exchange(ref _evicted, 1) != 0)
        {
            return;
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
