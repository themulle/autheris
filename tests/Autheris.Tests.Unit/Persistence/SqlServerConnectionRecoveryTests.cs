using System.Collections;
using System.Collections.Concurrent;
using System.Data;
using System.Data.Common;
using System.Diagnostics.Metrics;
using Autheris.Domain.Common;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Governance;
using Autheris.Tests.Unit.Sql;
using Microsoft.Data.SqlClient;
using Shouldly;

namespace Autheris.Tests.Unit.Persistence;

/// <summary>
/// Issue #1810: a SQL Server error that leaves the session unusable (fatal class, broken transport, a connection no longer open) clears the
/// connection's pool, so a poisoned session is never handed out again; the original exception is always rethrown unchanged.
/// Issue #1815: a cancelled or timed-out command on a session that is still open does not clear the pool (the rental probe catches a
/// poisoned session instead), and a data source's pool is cleared at most once per interval.
/// </summary>
public sealed class SqlServerConnectionRecoveryTests
{
    private const string Secret = "secret-caller-4711";

    private static SqlException Sql(int number, byte errorClass, string message = "m") =>
        MigrationFailureDiagnosticsTests.TryCreateSqlException(number, lineNumber: 1, errorClass, state: 1, message, procedure: "")
        ?? throw new InvalidOperationException("SqlClient changed its internal SqlError API");

    [Theory]
    [InlineData(0, 11, ConnectionState.Open, null)]
    [InlineData(0, 11, ConnectionState.Broken, SourceConnectionEvictionReasons.SevereError)]
    [InlineData(0, 20, ConnectionState.Open, SourceConnectionEvictionReasons.SevereError)]
    [InlineData(50000, 21, ConnectionState.Open, SourceConnectionEvictionReasons.SevereError)]
    [InlineData(-2, 11, ConnectionState.Open, null)]
    [InlineData(-2, 11, ConnectionState.Closed, SourceConnectionEvictionReasons.Timeout)]
    [InlineData(10054, 16, ConnectionState.Open, SourceConnectionEvictionReasons.ConnectionBroken)]
    [InlineData(233, 16, ConnectionState.Open, SourceConnectionEvictionReasons.ConnectionBroken)]
    [InlineData(3980, 16, ConnectionState.Open, null)]
    [InlineData(2627, 14, ConnectionState.Closed, SourceConnectionEvictionReasons.ConnectionBroken)]
    [InlineData(2627, 14, ConnectionState.Open, null)]
    [InlineData(245, 16, ConnectionState.Open, null)]
    [InlineData(0, 10, ConnectionState.Open, null)]
    public void Classifier_evicts_only_errors_that_leave_the_session_unusable(int number, byte errorClass, ConnectionState state, string? expected)
    {
        SqlServerConnectionFailureClassifier.Classify(new InvalidOperationException("wrap", Sql(number, errorClass)), state).ShouldBe(expected);
    }

    [Fact]
    public void Classifier_treats_transport_exceptions_as_broken_and_plain_cancellation_as_harmless()
    {
        SqlServerConnectionFailureClassifier.Classify(new IOException("reset"), ConnectionState.Open).ShouldBe(SourceConnectionEvictionReasons.ConnectionBroken);
        SqlServerConnectionFailureClassifier.Classify(new System.Net.Sockets.SocketException(10054), ConnectionState.Open).ShouldBe(SourceConnectionEvictionReasons.ConnectionBroken);
        SqlServerConnectionFailureClassifier.Classify(new OperationCanceledException(), ConnectionState.Open).ShouldBeNull();
        SqlServerConnectionFailureClassifier.Classify(new InvalidOperationException("x"), ConnectionState.Open).ShouldBeNull();
    }

    [Fact]
    public async Task Fatal_error_on_execute_clears_the_pool_once_and_rethrows_the_original()
    {
        var failure = Sql(0, 20, "A severe error occurred on the current command.");
        var (connection, driver, evictor, tracker, _) = Guarded(_ => throw failure, "erp");
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";

        (await Should.ThrowAsync<SqlException>(() => command.ExecuteReaderAsync())).ShouldBeSameAs(failure);
        (await Should.ThrowAsync<SqlException>(() => command.ExecuteReaderAsync())).ShouldBeSameAs(failure);

        evictor.Cleared.ShouldBe([driver], "the pool of the failing connection is cleared once");
        tracker.EvictedWithin("erp", TimeSpan.FromMinutes(1)).ShouldBeTrue();
    }

    [Fact]
    public async Task Deadline_or_timeout_while_reading_rows_keeps_the_pool()
    {
        var timeout = Sql(-2, 11, "Execution Timeout Expired.");
        var (connection, _, evictor, tracker, _) = Guarded(_ => new FailingReader(timeout), "erp");
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";

        await using var reader = await command.ExecuteReaderAsync();
        (await Should.ThrowAsync<SqlException>(() => reader.ReadAsync())).ShouldBeSameAs(timeout);

        evictor.Cleared.ShouldBeEmpty("a timeout on an open session is left to the rental probe");
        tracker.LastEviction("erp").ShouldBeNull();
    }

    [Fact]
    public async Task Client_abort_keeps_the_pool()
    {
        var cancelled = Sql(0, 11, "Operation cancelled by user.");
        var (connection, _, evictor, tracker, _) = Guarded(_ => throw cancelled, "erp");
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";

        (await Should.ThrowAsync<SqlException>(() => command.ExecuteReaderAsync())).ShouldBeSameAs(cancelled);
        var (plain, _, plainEvictor, _, _) = Guarded(_ => throw new OperationCanceledException(), "erp");
        await using var plainCommand = plain.CreateCommand();
        plainCommand.CommandText = "SELECT 1";
        await Should.ThrowAsync<OperationCanceledException>(() => plainCommand.ExecuteReaderAsync());

        evictor.Cleared.ShouldBeEmpty();
        plainEvictor.Cleared.ShouldBeEmpty();
        tracker.LastEviction("erp").ShouldBeNull();
    }

    [Fact]
    public async Task Transport_error_while_reading_rows_clears_the_pool()
    {
        var reset = Sql(10054, 20, "A transport-level error has occurred.");
        var (connection, driver, evictor, _, _) = Guarded(_ => new FailingReader(reset), "erp");
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";

        await using var reader = await command.ExecuteReaderAsync();
        (await Should.ThrowAsync<SqlException>(() => reader.ReadAsync())).ShouldBeSameAs(reset);

        evictor.Cleared.ShouldBe([driver]);
    }

    [Fact]
    public void Pool_of_a_source_is_cleared_at_most_once_per_interval_and_suppressed_clears_are_counted()
    {
        var source = "erp-" + Guid.NewGuid().ToString("N");
        var suppressed = new ConcurrentBag<string>();
        using var listener = Listen(SqlServerConnectionRecovery.SuppressedEvictionCounterName, source, suppressed);
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider();
        var tracker = new SourceConnectionFailureTracker(time);
        var evictor = new RecordingEvictor();
        var failure = Sql(0, 20);
        var first = new FakeDbConnection();
        var second = new FakeDbConnection();
        var third = new FakeDbConnection();
        var other = new FakeDbConnection();

        new SqlServerConnectionRecovery(source, evictor, tracker, null).Observe(first, failure);
        var within = new SqlServerConnectionRecovery(source, evictor, tracker, null);
        within.Observe(second, failure);
        new SqlServerConnectionRecovery(source + "-other", evictor, tracker, null).Observe(other, failure);
        time.Advance(SqlServerConnectionRecovery.PoolClearInterval);
        new SqlServerConnectionRecovery(source, evictor, tracker, null).Observe(third, failure);

        evictor.Cleared.ShouldBe([first, other, third], "the second clear of the same source within the interval is skipped; other sources are independent");
        within.Evicted.ShouldBeTrue();
        suppressed.ShouldBe([$"data_source={source},reason=severe_error"]);
    }

    [Fact]
    public async Task Statement_error_keeps_the_connection_pooled()
    {
        var (connection, _, evictor, tracker, _) = Guarded(_ => throw Sql(2627, 14), "erp");
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";

        await Should.ThrowAsync<SqlException>(() => command.ExecuteReaderAsync());

        evictor.Cleared.ShouldBeEmpty();
        tracker.LastEviction("erp").ShouldBeNull();
    }

    [Fact]
    public async Task A_failing_evictor_never_masks_the_original_error()
    {
        var failure = Sql(0, 20);
        var log = new CapturingLogger();
        var driver = new FakeDbConnection(() => new FakeDbCommand { OnExecuteReader = (_, _) => throw failure });
        var recovery = new SqlServerConnectionRecovery("erp", new RecordingEvictor { Throw = true }, null, log);
        await using var connection = new MetadataGuardedConnection(driver, DatabaseDialect.SqlServer, recovery: recovery);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";

        (await Should.ThrowAsync<SqlException>(() => command.ExecuteReaderAsync())).ShouldBeSameAs(failure);
        log.Warnings.ShouldContain(m => m.Contains("Clearing the SQL Server pool of data source erp failed"));
    }

    [Fact]
    public async Task Other_dialects_get_the_driver_reader_unwrapped()
    {
        var driverReader = new FailingReader(new InvalidOperationException("x"));
        var driver = new FakeDbConnection(() => new FakeDbCommand { OnExecuteReader = (_, _) => Task.FromResult<DbDataReader>(driverReader) });
        await using var connection = new MetadataGuardedConnection(driver, DatabaseDialect.PostgreSql);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";

        (await command.ExecuteReaderAsync()).ShouldBeSameAs(driverReader);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Eviction_log_and_metric_carry_no_connection_string_or_message()
    {
        var source = "erp-" + Guid.NewGuid().ToString("N");
        var tags = new ConcurrentBag<string>();
        using var listener = Listen(SqlServerConnectionRecovery.EvictionCounterName, source, tags);

        var failure = Sql(0, 20, $"A severe error occurred. Value '{Secret}'.");
        var (connection, driver, _, _, log) = Guarded(_ => throw failure, source);
        driver.ConnectionString = "Server=infor-db.corp.local;User ID=svc;Password=hunter2";
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT * FROM t WHERE k = '{Secret}'";

        await Should.ThrowAsync<SqlException>(() => command.ExecuteReaderAsync());

        tags.ShouldBe([$"data_source={source},reason=severe_error"]);
        var entry = log.Entries.ShouldHaveSingleItem();
        entry.Exception.ShouldBeNull();
        entry.Message.ShouldContain($"data source {source}");
        entry.Message.ShouldContain("ErrorNumber=0");
        entry.Message.ShouldContain("ErrorSeverityClass=20");
        foreach (var leak in new[] { Secret, "hunter2", "infor-db", "Password", "severe error occurred", "SELECT" })
        {
            entry.Message.ShouldNotContain(leak, Case.Insensitive);
        }
    }

    internal static MeterListener Listen(string counterName, string source, ConcurrentBag<string> tags)
    {
        var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Name == counterName)
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, _, measured, _) =>
        {
            var pairs = measured.ToArray();
            if (pairs.Any(t => Equals(t.Value, source)))
            {
                tags.Add(string.Join(",", pairs.Select(t => $"{t.Key}={t.Value}")));
            }
        });
        listener.Start();
        return listener;
    }

    private static (MetadataGuardedConnection Connection, FakeDbConnection Driver, RecordingEvictor Evictor, SourceConnectionFailureTracker Tracker, CapturingLogger Log) Guarded(
        Func<CancellationToken, DbDataReader> execute, string source)
    {
        var driver = new FakeDbConnection(() => new FakeDbCommand { OnExecuteReader = (_, ct) => Task.FromResult(execute(ct)) });
        var evictor = new RecordingEvictor();
        var tracker = new SourceConnectionFailureTracker();
        var log = new CapturingLogger();
        var recovery = new SqlServerConnectionRecovery(source, evictor, tracker, log);
        return (new MetadataGuardedConnection(driver, DatabaseDialect.SqlServer, recovery: recovery), driver, evictor, tracker, log);
    }

    internal sealed class RecordingEvictor : ISourcePoolEvictor
    {
        public List<DbConnection> Cleared { get; } = [];

        public bool Throw { get; init; }

        public void ClearPool(DbConnection driverConnection)
        {
            Cleared.Add(driverConnection);
            if (Throw)
            {
                throw new InvalidOperationException("pool gone");
            }
        }
    }

    /// <summary>A reader whose every row fetch fails with <paramref name="failure"/>.</summary>
    private sealed class FailingReader(Exception failure) : DbDataReader
    {
        public override object this[int ordinal] => throw new NotSupportedException();
        public override object this[string name] => throw new NotSupportedException();
        public override int Depth => 0;
        public override int FieldCount => 0;
        public override bool HasRows => true;
        public override bool IsClosed => false;
        public override int RecordsAffected => -1;
        public override bool GetBoolean(int ordinal) => throw new NotSupportedException();
        public override byte GetByte(int ordinal) => throw new NotSupportedException();
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override char GetChar(int ordinal) => throw new NotSupportedException();
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override string GetDataTypeName(int ordinal) => throw new NotSupportedException();
        public override DateTime GetDateTime(int ordinal) => throw new NotSupportedException();
        public override decimal GetDecimal(int ordinal) => throw new NotSupportedException();
        public override double GetDouble(int ordinal) => throw new NotSupportedException();
        public override IEnumerator GetEnumerator() => throw new NotSupportedException();
        public override Type GetFieldType(int ordinal) => throw new NotSupportedException();
        public override float GetFloat(int ordinal) => throw new NotSupportedException();
        public override Guid GetGuid(int ordinal) => throw new NotSupportedException();
        public override short GetInt16(int ordinal) => throw new NotSupportedException();
        public override int GetInt32(int ordinal) => throw new NotSupportedException();
        public override long GetInt64(int ordinal) => throw new NotSupportedException();
        public override string GetName(int ordinal) => throw new NotSupportedException();
        public override int GetOrdinal(string name) => throw new NotSupportedException();
        public override string GetString(int ordinal) => throw new NotSupportedException();
        public override object GetValue(int ordinal) => throw new NotSupportedException();
        public override int GetValues(object[] values) => throw new NotSupportedException();
        public override bool IsDBNull(int ordinal) => throw new NotSupportedException();
        public override bool NextResult() => false;
        public override bool Read() => throw failure;
        public override Task<bool> ReadAsync(CancellationToken cancellationToken) => Task.FromException<bool>(failure);
    }
}
