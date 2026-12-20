namespace Autheris.Tests.Unit.Procedures;

using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// The affected-row cap of an execute-write grant on a write procedure: SQL Server runs a capped call in a transaction that is committed only
/// when the reported count is within the cap; a larger count or no count rolls it back (fail closed). PostgreSQL write procedures are never
/// admitted, so a capped call never reaches the database there.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProcedureWriteRowCapInvokerTests
{
    private const string WriteYaml = """
        name: post_order
        procedure: api.usp_PostOrder
        mode: write
        parameters:
          - name: customer_id
            type: int
          - name: actor_sid
            context: user_sid
        """;

    private static readonly ProcedureSecurityContext Security = new("S-1-5-21-1003", null);

    private static (ProcedureInvoker Invoker, TxConnection Connection) Create(int reportedRows, string provider = "SqlServer")
    {
        var connection = new TxConnection(reportedRows);
        var options = Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>
                {
                    ["default"] = new() { ConnectionString = "Server=localhost;", Provider = provider }
                }
            },
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true, ConnectionName = "default" } }
        });
        var initializer = Substitute.For<IDbSessionContextInitializer>();
        initializer.InitializeSessionAsync(Arg.Any<DbConnection>(), Arg.Any<DatabaseDialect>(), Arg.Any<string?>(), Arg.Any<string?>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(_ => Task.FromResult<DbTransaction?>(connection.Begin()));
        var invoker = new ProcedureInvoker(new ProcedureConnectionProvider(new SingleConnectionFactory(connection), options), options, initializer);
        return (invoker, connection);
    }

    private static Task<ProcedureWriteOutcome> Run(ProcedureInvoker invoker, long? cap) =>
        invoker.ExecuteWriteAsync(TestProcedureYaml.Definition(WriteYaml), new Dictionary<string, object?> { ["customer_id"] = 7 }, Security, cap, CancellationToken.None);

    [Theory]
    [InlineData(1, 5)]
    [InlineData(5, 5)]
    public async Task SqlServer_CappedCall_WithinCap_CommitsInsideATransaction(int reported, long cap)
    {
        var (invoker, connection) = Create(reported);

        var outcome = await Run(invoker, cap);

        outcome.RowsAffected.ShouldBe(reported);
        connection.Log.ShouldBe(["INIT", "BEGIN", "CALL:tx", "COMMIT"]);
    }

    [Theory]
    [InlineData(6, 5)]
    [InlineData(50_000, 10)]
    public async Task SqlServer_CappedCall_OverCap_RollsBackAndRefuses(int reported, long cap)
    {
        var (invoker, connection) = Create(reported);

        var ex = await Should.ThrowAsync<ProcedureWriteRowCapExceededException>(() => Run(invoker, cap));

        ex.RowsAffected.ShouldBe(reported);
        ex.MaxAffectedRows.ShouldBe(cap);
        connection.Log.ShouldBe(["INIT", "BEGIN", "CALL:tx", "ROLLBACK"]);
    }

    [Fact]
    public async Task SqlServer_CappedCall_WithoutReportedCount_RollsBackAndRefuses()
    {
        // SET NOCOUNT ON in the procedure: the driver reports -1, so the cap cannot be checked and the call fails closed
        var (invoker, connection) = Create(-1);

        var ex = await Should.ThrowAsync<ProcedureWriteRowCapExceededException>(() => Run(invoker, 5));

        ex.RowsAffected.ShouldBeNull();
        connection.Log.ShouldBe(["INIT", "BEGIN", "CALL:tx", "ROLLBACK"]);
    }

    [Fact]
    public async Task SqlServer_UncappedCall_RunsWithoutAnAutherisTransaction()
    {
        var (invoker, connection) = Create(50_000);

        var outcome = await Run(invoker, null);

        outcome.RowsAffected.ShouldBe(50_000);
        connection.Log.ShouldBe(["INIT", "CALL"]);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    public async Task NonPositiveCap_IsRefusedBeforeAnyDatabaseAccess(long cap)
    {
        var (invoker, connection) = Create(1);

        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => Run(invoker, cap));

        connection.Log.ShouldBeEmpty();
    }

    [Fact]
    public async Task PostgreSql_CappedWriteCall_NeverReachesTheDatabase()
    {
        var (invoker, connection) = Create(1, provider: "PostgreSql");

        var ex = await Should.ThrowAsync<InvalidOperationException>(() => Run(invoker, 5));

        ex.Message.ShouldBe(ProcedureConnectionProvider.WriteDialectUnsupportedMessage);
        connection.Log.ShouldNotContain(entry => entry.StartsWith("CALL", StringComparison.Ordinal));
    }

    private sealed class SingleConnectionFactory(DbConnection connection) : ISqlConnectionFactory
    {
        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default) => Task.FromResult(connection);
    }

    /// <summary>Records the init batch, the transaction calls and the procedure call (with whether it ran inside the transaction).</summary>
    private sealed class TxConnection(int reportedRows) : DbConnection
    {
        public List<string> Log { get; } = [];

        [AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "test";
        public override string DataSource => "test";
        public override string ServerVersion => "1.0";
        public override ConnectionState State => ConnectionState.Open;

        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }

        public DbTransaction Begin()
        {
            Log.Add("BEGIN");
            return new TxTransaction(this);
        }

        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => Begin();

        protected override DbCommand CreateDbCommand()
        {
            var cmd = new SpyDbCommand { Connection = this };
            cmd.OnExecuteNonQuery = _ =>
            {
                if (cmd.CommandType != CommandType.StoredProcedure)
                {
                    Log.Add("INIT");
                    return 0;
                }

                Log.Add(cmd.Transaction is null ? "CALL" : "CALL:tx");
                return reportedRows;
            };
            return cmd;
        }
    }

    private sealed class TxTransaction(TxConnection connection) : DbTransaction
    {
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
        protected override DbConnection DbConnection => connection;
        public override void Commit() => connection.Log.Add("COMMIT");
        public override void Rollback() => connection.Log.Add("ROLLBACK");
    }
}
