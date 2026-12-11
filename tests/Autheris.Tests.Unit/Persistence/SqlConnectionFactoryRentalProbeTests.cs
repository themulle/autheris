using System.Data.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Governance;
using Autheris.Tests.Unit.Sql;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

/// <summary>
/// Issue #1815: the pin-and-verify commands run on every SQL Server rental are the probe of a pooled session. A session that fails them
/// (for example one a cancelled command left unusable, #1810) is never handed out: the pool is cleared and the rental is retried once
/// with a fresh session.
/// </summary>
public sealed class SqlConnectionFactoryRentalProbeTests
{
    private static readonly DataSourceConnectionOptions Erp = new() { Provider = "SqlServer", ConnectionString = "Server=erp;Database=LN;Encrypt=True" };

    private static SqlException Poisoned() =>
        MigrationFailureDiagnosticsTests.TryCreateSqlException(0, lineNumber: 1, 11, state: 1, "A severe error occurred on the current command.", procedure: "")
        ?? throw new InvalidOperationException("SqlClient changed its internal SqlError API");

    /// <summary>A driver session: its ANSI pin either succeeds (the verify reads 1) or fails with <paramref name="pinFailure"/>.</summary>
    private static FakeDbConnection Session(Exception? pinFailure) =>
        new(() => new VerifyingCommand
        {
            OnExecuteNonQuery = _ => pinFailure is null ? Task.FromResult(0) : Task.FromException<int>(pinFailure)
        });

    private static (SqlConnectionFactory Factory, SqlServerConnectionRecoveryTests.RecordingEvictor Evictor, SourceConnectionFailureTracker Tracker, ServiceProvider Services) Create(
        Queue<FakeDbConnection> sessions)
    {
        var gateway = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase) { ["erp"] = Erp }
            }
        };
        var tracker = new SourceConnectionFailureTracker(new Microsoft.Extensions.Time.Testing.FakeTimeProvider());
        var services = new ServiceCollection().AddSingleton(Options.Create(gateway)).AddSingleton(tracker).BuildServiceProvider();
        var evictor = new SqlServerConnectionRecoveryTests.RecordingEvictor();
        var factory = new SqlConnectionFactory(new TestHostEnvironment(Environments.Development), null, services)
        {
            SqlServerDriverConnectionFactory = _ => sessions.Dequeue(),
            SqlServerPoolEvictor = evictor
        };
        return (factory, evictor, tracker, services);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Failed_rental_probe_clears_the_pool_and_retries_once_with_a_fresh_session()
    {
        var poisoned = Session(Poisoned());
        var fresh = Session(null);
        var (factory, evictor, tracker, services) = Create(new Queue<FakeDbConnection>([poisoned, fresh]));
        await using var _ = services;

        await using var connection = await factory.CreateOpenConnectionAsync(Erp);

        evictor.Cleared.ShouldBe([poisoned], "the pool of the poisoned session is cleared, so it is never handed out again");
        tracker.EvictedWithin("erp", TimeSpan.FromMinutes(1)).ShouldBeTrue("the eviction reaches the readiness check under the source name");
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";
        await command.ExecuteNonQueryAsync();
        fresh.Commands.Count.ShouldBe(3, "the caller's statement runs on the fresh session (pin, verify, statement)");
        poisoned.Commands.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Second_failed_rental_probe_fails_closed_with_the_original_error()
    {
        var first = Poisoned();
        var second = Poisoned();
        var (factory, evictor, _, services) = Create(new Queue<FakeDbConnection>([Session(first), Session(second)]));
        await using var _ = services;

        (await Should.ThrowAsync<SqlException>(() => factory.CreateOpenConnectionAsync(Erp))).ShouldBeSameAs(second);

        evictor.Cleared.Count.ShouldBe(1, "the second clear within the interval is suppressed; the rental is not retried again");
    }

    [Fact]
    public async Task Rental_cancelled_by_the_caller_is_neither_retried_nor_clears_the_pool()
    {
        using var cts = new CancellationTokenSource();
        var cancelled = Poisoned();
        var session = new FakeDbConnection(() => new VerifyingCommand
        {
            OnExecuteNonQuery = _ =>
            {
                cts.Cancel();
                return Task.FromException<int>(cancelled);
            }
        });
        var (factory, evictor, _, services) = Create(new Queue<FakeDbConnection>([session]));
        await using var _ = services;

        (await Should.ThrowAsync<SqlException>(() => factory.CreateOpenConnectionAsync(Erp, cts.Token))).ShouldBeSameAs(cancelled);

        evictor.Cleared.ShouldBeEmpty();
    }

    [Fact]
    public async Task Source_name_is_resolved_for_an_entry_of_another_configuration_snapshot()
    {
        // CDC hands over the entry of IOptionsMonitor.CurrentValue, a different instance with the same configuration
        var cdcSnapshot = new DataSourceConnectionOptions { Provider = Erp.Provider, ConnectionString = Erp.ConnectionString };
        var (factory, evictor, tracker, services) = Create(new Queue<FakeDbConnection>([Session(Poisoned()), Session(null)]));
        await using var _ = services;

        await using var connection = await factory.CreateOpenConnectionAsync(cdcSnapshot);

        evictor.Cleared.Count.ShouldBe(1);
        tracker.EvictedWithin("erp", TimeSpan.FromMinutes(1)).ShouldBeTrue();
        tracker.LastEviction("unnamed").ShouldBeNull();
    }

    [Fact]
    public async Task Ambiguous_connection_string_stays_unnamed()
    {
        var twin = new DataSourceConnectionOptions { Provider = Erp.Provider, ConnectionString = Erp.ConnectionString };
        var gateway = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase) { ["erp"] = Erp, ["erp2"] = twin }
            }
        };
        var tracker = new SourceConnectionFailureTracker();
        await using var services = new ServiceCollection().AddSingleton(Options.Create(gateway)).AddSingleton(tracker).BuildServiceProvider();
        var sessions = new Queue<FakeDbConnection>([Session(Poisoned()), Session(null)]);
        var factory = new SqlConnectionFactory(new TestHostEnvironment(Environments.Development), null, services)
        {
            SqlServerDriverConnectionFactory = _ => sessions.Dequeue(),
            SqlServerPoolEvictor = new SqlServerConnectionRecoveryTests.RecordingEvictor()
        };

        await using var connection = await factory.CreateOpenConnectionAsync(new DataSourceConnectionOptions { Provider = Erp.Provider, ConnectionString = Erp.ConnectionString });

        tracker.LastEviction("erp").ShouldBeNull();
        tracker.LastEviction("erp2").ShouldBeNull();
        tracker.LastEviction("unnamed").ShouldNotBeNull();
    }

    /// <summary>A command whose scalar reads 1, so the ANSI verify of the rental succeeds.</summary>
    private sealed class VerifyingCommand : FakeDbCommand
    {
        public override object? ExecuteScalar() => 1;
    }
}
