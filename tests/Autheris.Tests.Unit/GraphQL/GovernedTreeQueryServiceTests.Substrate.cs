using System.Data.Common;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// #1859: a GraphQL tree statement runs on the execution substrate of <c>GovernedSqlExecutor</c>: a fail-closed audit record with the keyed
/// compiled-statement digest before the statement runs, and the overall statement deadline of the data source profile.
/// </summary>
public sealed partial class GovernedTreeQueryServiceTests
{
    private sealed class HangingFactory : ISqlConnectionFactory
    {
        public int Opened;

        public async Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            Interlocked.Increment(ref Opened);
            // Never completes on its own: only the statement deadline or the caller can end the wait.
            await new TaskCompletionSource().Task.WaitAsync(ct).ConfigureAwait(false);
            return new StubJsonDbConnection("[]");
        }
    }

    private static AuditLogEntry StatementRecord(Fixture fixture) =>
        fixture.Audit.ReceivedCalls()
            .Where(c => c.GetMethodInfo().Name == nameof(IAuditLogRepository.RecordAuditEventAsync))
            .Select(c => (AuditLogEntry)c.GetArguments()[0]!)
            .Single(e => e.EventType == AuditEventTypes.GraphQlTreeStatement);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Statement_audit_record_carries_the_digest_and_no_values()
    {
        var fixture = Create();
        var tree = new TreeQueryNode(Authors, ["id", "name"])
        {
            Where = new TreeComparison("name", TreeFilterOperator.Eq, "secret-value-42")
        };

        await fixture.ExecuteAsync(Caller(), tree, null);

        var record = StatementRecord(fixture);
        record.Decision.ShouldBe("ALLOW");
        record.TargetTable.ShouldBe(Authors.ToString());
        using var details = JsonDocument.Parse(record.DetailsJson!);
        details.RootElement.GetProperty("sql.compiled_digest").GetString()!.ShouldMatch("^[0-9A-F]{64}$");
        details.RootElement.GetProperty("compiler").GetString().ShouldBe(GovernedTreeQueryService.TreeCompilerName);
        details.RootElement.GetProperty("dialect").GetString().ShouldBe("PostgreSql");
        details.RootElement.GetProperty("bind_count").GetInt32().ShouldBeGreaterThan(0);
        details.RootElement.TryGetProperty("compiledSql", out _).ShouldBeFalse();
        record.DetailsJson.ShouldNotContain("secret-value-42");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Digest_is_stable_for_the_same_statement_shape_and_independent_of_values()
    {
        var first = Create();
        var second = Create();

        await first.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]) { Where = new TreeComparison("name", TreeFilterOperator.Eq, "a") }, null);
        await second.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]) { Where = new TreeComparison("name", TreeFilterOperator.Eq, "b") }, null);

        Digest(StatementRecord(first)).ShouldBe(Digest(StatementRecord(second)));

        static string Digest(AuditLogEntry e)
        {
            using var d = JsonDocument.Parse(e.DetailsJson!);
            return d.RootElement.GetProperty("sql.compiled_digest").GetString()!;
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Digest_unavailable_fails_closed_before_execution()
    {
        var env = new Microsoft.Extensions.Hosting.Internal.HostingEnvironment { EnvironmentName = "Production" };
        var digester = new CompiledSqlAuditDigester(Options.Create(new GatewayOptions()), secretProvider: null, environment: env);
        var fixture = Create(digester: digester);

        await Should.ThrowAsync<InvalidOperationException>(() => fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null));

        fixture.Factory.Opened.ShouldBe(0);
        fixture.Audit.ReceivedCalls().Select(c => c.GetArguments().FirstOrDefault()).OfType<AuditLogEntry>()
            .ShouldNotContain(e => e.EventType == AuditEventTypes.GraphQlTreeStatement);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Failed_statement_audit_write_fails_closed_before_execution()
    {
        var fixture = Create();
        fixture.Audit.RecordAuditEventAsync(Arg.Is<AuditLogEntry>(e => e.EventType == AuditEventTypes.GraphQlTreeStatement), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new InvalidOperationException("audit store down")));

        await Should.ThrowAsync<Exception>(() => fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null));

        fixture.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Deadline_cancels_the_statement_and_surfaces_as_timeout()
    {
        var hanging = new HangingFactory();
        var fixture = Create(connectionFactory: hanging, statementDeadline: TimeSpan.FromMilliseconds(200));

        var ex = await Should.ThrowAsync<TimeoutException>(() => fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null));

        ex.Message.ShouldBe("The statement exceeded its overall time limit.");
        hanging.Opened.ShouldBe(1);
    }

    [Fact]
    public async Task Caller_cancellation_stays_a_cancellation()
    {
        var hanging = new HangingFactory();
        var fixture = Create(connectionFactory: hanging, statementDeadline: TimeSpan.FromMinutes(5));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        await Should.ThrowAsync<OperationCanceledException>(() => fixture.ExecuteAsync(Caller(), new TreeQueryNode(Authors, ["id"]), null, ct: cts.Token));
    }

    [Theory]
    [InlineData(DatabaseDialect.PostgreSql)]
    [InlineData(DatabaseDialect.SqlServer)]
    [InlineData(DatabaseDialect.Databricks)]
    [InlineData(DatabaseDialect.Oracle)]
    public void Tree_dialect_support_is_the_built_in_descriptor_capability(DatabaseDialect dialect)
    {
        var descriptor = Autheris.Application.Sql.Dialects.ISqlDialectRegistry.Default.GetProvider(dialect).Descriptor;

        TreeSqlCompiler.SupportsTreeCompile(dialect).ShouldBe(descriptor.SupportsTreeCompile);
    }
}
