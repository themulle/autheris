namespace Autheris.Tests.Unit.Procedures;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>PostgreSQL write path of the procedure invoker: bound lock timeout, command shape, rollback on every failure path.</summary>
public sealed class ProcedureInvokerWriteTests
{
    private const string Secret = "secret-driver-detail-for-table dbo.Hidden";

    private const string Yaml =
        "name: post_note\nprocedure: api.usp_post\nmode: write\nschema: sales\nproduct_owner: S-1-5-21-1002\n" +
        "parameters:\n  - name: p_note\n    type: nvarchar(50)\n";

    private sealed class PgFakeException(string sqlState, string message) : DbException(message)
    {
        public override string SqlState { get; } = sqlState;
    }

    private sealed class SqlServerFakeException(int number) : DbException("x")
    {
        public int Number { get; } = number;
    }

    private sealed class Factory(DbConnection connection) : ISqlConnectionFactory
    {
        public async Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            await connection.OpenAsync(ct);
            return connection;
        }
    }

    private sealed class Harness
    {
        public List<string> Commands { get; } = [];
        public Dictionary<string, IReadOnlyDictionary<string, object?>> Parameters { get; } = [];
        public List<DbTransaction?> Transactions { get; } = [];
        public int Commits { get; private set; }
        public int Rollbacks { get; private set; }
        public ProcedureInvoker Invoker { get; }
        public ProcedureDefinition Definition { get; } = TestProcedureYaml.Definition(Yaml);

        public Harness(Func<string, IReadOnlyDictionary<string, object?>, int>? onCommand = null, int lockTimeoutMs = 1234)
        {
            var connection = new CallbackDbConnection(
                (_, _) => throw new InvalidOperationException("no reader expected"),
                executeNonQuery: (text, parameters) =>
                {
                    Parameters[text] = parameters;
                    return onCommand?.Invoke(text, parameters) ?? -1;
                },
                onCommit: () => Commits++,
                onRollback: () => Rollbacks++)
            {
                OnCommandExecuting = (text, tx) =>
                {
                    Commands.Add(text);
                    Transactions.Add(tx);
                }
            };
            connection.OnTransactionDisposedUncommitted = () => Rollbacks++;

            var options = Options.Create(new GatewayOptions
            {
                DataSources = new SqlDataSourceOptions
                {
                    Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["pg"] = new() { Provider = "PostgreSql", ConnectionString = "Host=pg;" }
                    }
                },
                SqlEndpoints = new SqlEndpointsOptions
                {
                    Procedures = new ProcedureEndpointsOptions { Enabled = true, ConnectionName = "pg", LockTimeoutMs = lockTimeoutMs }
                }
            });
            Invoker = new ProcedureInvoker(new ProcedureConnectionProvider(new Factory(connection), options), options);
        }

        public Task<ProcedureWriteOutcome> RunAsync(string note = "hello", CancellationToken ct = default) =>
            Invoker.ExecuteWriteAsync(
                Definition,
                new Dictionary<string, object?> { ["p_note"] = note },
                new ProcedureSecurityContext("tenant-a", "S-1-5-21-1", "AUDIT"),
                ct);
    }

    private static bool IsCall(string text) => text == "api.usp_post";

    [Theory]
    [InlineData(0, "0ms")]
    [InlineData(200, "200ms")]
    [InlineData(60000, "60000ms")]
    public void PgLockTimeoutValue_FormatsInvariantMilliseconds(int ms, string expected) =>
        ProcedureInvoker.PgLockTimeoutValue(ms).ShouldBe(expected);

    [Fact]
    public void IsTransactionControlViolation_Matches_2D000_Without_Number_Only()
    {
        ProcedureInvoker.IsTransactionControlViolation(new PgFakeException("2D000", "x")).ShouldBeTrue();
        ProcedureInvoker.IsTransactionControlViolation(new PgFakeException("P0001", "x")).ShouldBeFalse();
        ProcedureInvoker.IsTransactionControlViolation(new SqlServerFakeException(50001)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_PostgreSql_Success_CommitsOnceAndReportsNoAffectedRows()
    {
        var h = new Harness();

        var outcome = await h.RunAsync();

        outcome.RowsAffected.ShouldBeNull();
        h.Commits.ShouldBe(1);
        h.Rollbacks.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_PostgreSql_LockTimeoutIsBoundAndLocal()
    {
        var h = new Harness();

        await h.RunAsync();

        int lockIndex = h.Commands.IndexOf(ProcedureInvoker.PgLockTimeoutSql);
        int callIndex = h.Commands.FindIndex(IsCall);
        lockIndex.ShouldBeGreaterThan(0, "the lock timeout follows the session initialisation");
        callIndex.ShouldBeGreaterThan(lockIndex);
        h.Transactions[lockIndex].ShouldNotBeNull();
        h.Parameters[ProcedureInvoker.PgLockTimeoutSql].ShouldContainKeyAndValue("@v", "1234ms");
        ProcedureInvoker.PgLockTimeoutSql.ShouldContain("true)");
        ProcedureInvoker.PgLockTimeoutSql.ShouldNotContain("1234");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_PostgreSql_CommandTextIsNameOnly_ArgsAreParameters()
    {
        const string injection = "x'); DROP TABLE t; --";
        var h = new Harness();

        await h.RunAsync(injection);

        string call = h.Commands.Single(IsCall);
        call.ShouldNotContain(injection);
        call.ShouldNotContain("CALL", Case.Insensitive);
        h.Parameters[call]["@p_note"].ShouldBe(injection);
        h.Commands.ShouldAllBe(c => !c.Contains(injection, StringComparison.Ordinal));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("P0001")]
    [InlineData("2D000")]
    public async Task Write_PostgreSql_RollsBackOnBusinessAnd2D000(string sqlState)
    {
        var h = new Harness((text, _) => IsCall(text) ? throw new PgFakeException(sqlState, Secret) : -1);

        var ex = await Should.ThrowAsync<ProcedureBusinessException>(() => h.RunAsync());

        ex.SqlState.ShouldBe(sqlState);
        ex.Message.ShouldNotContain("secret");
        h.Commits.ShouldBe(0);
        h.Rollbacks.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_PostgreSql_RollsBackOnCancellation_NotRelabelled()
    {
        var h = new Harness((text, _) => IsCall(text) ? throw new OperationCanceledException() : -1);

        await Should.ThrowAsync<OperationCanceledException>(() => h.RunAsync());

        h.Commits.ShouldBe(0);
        h.Rollbacks.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_PostgreSql_RollsBackOnInitFailure()
    {
        var h = new Harness((text, _) => text == ProcedureInvoker.PgLockTimeoutSql ? throw new PgFakeException("08006", Secret) : -1);

        var ex = await Should.ThrowAsync<PgFakeException>(() => h.RunAsync());

        ex.ShouldNotBeAssignableTo<ProcedureBusinessException>();
        h.Commands.Any(IsCall).ShouldBeFalse();
        h.Commits.ShouldBe(0);
        h.Rollbacks.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_PostgreSql_UndeclaredSqlState_GenericError()
    {
        var h = new Harness((text, _) => IsCall(text) ? throw new PgFakeException("23505", Secret) : -1);

        var ex = await Should.ThrowAsync<DbException>(() => h.RunAsync());

        ex.ShouldNotBeAssignableTo<ProcedureBusinessException>();
        h.Commits.ShouldBe(0);
        h.Rollbacks.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_PostgreSql_DriverMessageNeverInResponse()
    {
        var h = new Harness((text, _) => IsCall(text) ? throw new PgFakeException("P0001", Secret) : -1);

        var ex = await Should.ThrowAsync<ProcedureBusinessException>(() => h.RunAsync());

        ex.Message.ShouldBe("The procedure rejected the request.");
        (ex.ToString()).ShouldNotContain("dbo.Hidden");
    }
}
