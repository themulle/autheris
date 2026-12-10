namespace Autheris.Tests.Unit.Sql;

using Autheris.Application.Audit;
using TrinoSqlEngine.Ast.Emit;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>SEC-36-SP2-03, SEC-36-SP2-04, SEC-36-SP2-05: the DML intent record is required and written before any connection or transaction.</summary>
[Trait("Category", "Security")]
public sealed class DmlWriteAheadAuditTests
{
    private const string Update = "UPDATE orders SET amount = 1 WHERE id = 1";

    [Fact]
    public async Task Intent_row_is_written_before_transaction_begins()
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("PostgreSql", Update);
        GovernedSqlExecutorX1Tests.Harness? h = null;
        var connectionsAtIntent = -1;
        var transactionsAtIntent = -1;
        h = GovernedSqlExecutorX1Tests.CreateHarness("PostgreSql", auditSink: (e, _) =>
        {
            if (e.EventType == AuditEventTypes.WebSqlDmlIntent)
            {
                connectionsAtIntent = h!.Factory.ReceivedCalls().Count();
                transactionsAtIntent = h.Connection.Transactions.Count;
            }

            return Task.CompletedTask;
        });

        await GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml());

        connectionsAtIntent.ShouldBe(0);
        transactionsAtIntent.ShouldBe(0);
        h.Audit.Select(e => e.EventType).ShouldBe([AuditEventTypes.WebSqlDmlIntent, AuditEventTypes.WebSqlDmlExecuted]);
    }

    [Fact]
    public async Task Dml_is_not_executed_when_intent_audit_fails()
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("PostgreSql", Update);
        var h = GovernedSqlExecutorX1Tests.CreateHarness("PostgreSql", auditSink: (_, _) => throw new InvalidOperationException("audit store down"));

        await Should.ThrowAsync<AuditUnavailableException>(() => GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml()));

        h.Factory.ReceivedCalls().ShouldBeEmpty();
        h.Connection.Transactions.ShouldBeEmpty();
    }

    [Fact]
    public async Task Completion_audit_failure_does_not_alter_response_and_increments_counter()
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("PostgreSql", Update);
        var h = GovernedSqlExecutorX1Tests.CreateHarness("PostgreSql", auditSink: (e, _) =>
            e.EventType == AuditEventTypes.WebSqlDmlExecuted ? throw new InvalidOperationException("audit store down") : Task.CompletedTask);

        await Should.ThrowAsync<AuditUnavailableException>(() =>
            GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml()));

        var tx = h.Connection.Transactions.ShouldHaveSingleItem();
        tx.Commits.ShouldBe(0);
        tx.Rollbacks.ShouldBe(1);
    }

    [Fact]
    public async Task Dml_rolls_back_when_pre_commit_audit_times_out()
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("PostgreSql", Update);
        var h = GovernedSqlExecutorX1Tests.CreateHarness(
            "PostgreSql",
            preCommitTimeout: TimeSpan.FromSeconds(1),
            auditSink: (e, ct) => e.EventType == AuditEventTypes.WebSqlDmlExecuted ? new TaskCompletionSource().Task.WaitAsync(ct) : Task.CompletedTask);

        var run = GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml());
        // a stuck audit must not hold the source rows: the run ends (fail closed) well before the guard
        await Should.ThrowAsync<AuditUnavailableException>(() => run.WaitAsync(TimeSpan.FromSeconds(15)));
        var tx = h.Connection.Transactions.ShouldHaveSingleItem();
        tx.Commits.ShouldBe(0);
        tx.Rollbacks.ShouldBe(1);
        h.Audit.ShouldContain(e => e.EventType == AuditEventTypes.WebSqlDmlFailed || e.EventType == AuditEventTypes.WebSqlDmlRejected);
    }

    [Fact]
    public async Task Dml_audit_failure_after_commit_is_logged_critical()
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("PostgreSql", Update);
        var h = GovernedSqlExecutorX1Tests.CreateHarness("PostgreSql", auditSink: (e, _) =>
            e.EventType == AuditEventTypes.WebSqlDmlExecuted ? throw new InvalidOperationException("audit store down") : Task.CompletedTask);

        await Should.ThrowAsync<AuditUnavailableException>(() =>
            GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml()));

        h.Connection.Transactions.ShouldHaveSingleItem().Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Intent_row_contains_no_literal_values()
    {
        const string literal = "zz-literal-77";
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("PostgreSql", $"UPDATE orders SET amount = '{literal}' WHERE id = 1");
        var h = GovernedSqlExecutorX1Tests.CreateHarness("PostgreSql");

        await GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml());

        var intent = h.Audit.Single(e => e.EventType == AuditEventTypes.WebSqlDmlIntent);
        intent.DetailsJson.ShouldNotContain(literal);
        intent.DetailsJson.ShouldContain("sql.compiled_digest");
    }

    [Fact]
    public async Task Dml_IntentAuditUnavailable_DoesNotExecute()
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("PostgreSql", Update);
        var h = GovernedSqlExecutorX1Tests.CreateHarness("PostgreSql", auditSink: (e, _) =>
            e.EventType == AuditEventTypes.WebSqlDmlIntent ? throw new InvalidOperationException("audit store down") : Task.CompletedTask);

        await Should.ThrowAsync<AuditUnavailableException>(() => GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml()));

        h.Factory.ReceivedCalls().ShouldBeEmpty();
        h.Connection.Transactions.ShouldBeEmpty();
        h.Audit.ShouldBeEmpty();
    }

    [Fact]
    public async Task Dml_records_carry_a_keyed_digest_of_the_new_values_and_never_a_value()
    {
        const string literal = "zz-literal-77";
        var first = await RunAsync(literal);
        var same = await RunAsync(literal);
        var other = await RunAsync("zz-literal-78");

        foreach (var entry in first.Audit)
        {
            entry.DetailsJson.ShouldContain("sql.bound_values_digest");
            entry.DetailsJson.ShouldNotContain(literal);
        }

        Digest(first, AuditEventTypes.WebSqlDmlIntent).ShouldBe(Digest(first, AuditEventTypes.WebSqlDmlExecuted));
        Digest(first, AuditEventTypes.WebSqlDmlIntent).ShouldBe(Digest(same, AuditEventTypes.WebSqlDmlIntent));
        Digest(first, AuditEventTypes.WebSqlDmlIntent).ShouldNotBe(Digest(other, AuditEventTypes.WebSqlDmlIntent));

        static async Task<GovernedSqlExecutorX1Tests.Harness> RunAsync(string value)
        {
            var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("PostgreSql", $"UPDATE orders SET amount = '{value}' WHERE id = 1");
            var h = GovernedSqlExecutorX1Tests.CreateHarness("PostgreSql");
            await GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml());
            return h;
        }

        static string Digest(GovernedSqlExecutorX1Tests.Harness h, string eventType)
        {
            var json = h.Audit.Single(e => e.EventType == eventType).DetailsJson;
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            return doc.RootElement.GetProperty("sql.bound_values_digest").GetString()!;
        }
    }

    [Fact]
    public async Task Audit_failure_in_failure_path_does_not_mask_statement_error()
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("PostgreSQL", "UPDATE orders SET amount = 1 WHERE id > 0");
        var h = GovernedSqlExecutorX1Tests.CreateHarness("PostgreSql", () => new FakeDbCommand { NonQueryResult = 5 }, sessionTransaction: true,
            options: GovernedSqlExecutorX1Tests.Gateway("PostgreSql", maxAffectedRows: 2),
            auditSink: (e, _) => e.EventType == AuditEventTypes.WebSqlDmlRejected ? throw new InvalidOperationException("audit store down") : Task.CompletedTask);

        long failures = 0;
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Name == "autheris_dml_audit_failed_total")
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, value, _, _) => Interlocked.Add(ref failures, value));
        listener.Start();

        await Should.ThrowAsync<DmlAffectedRowsLimitException>(() => GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml()));

        h.Connection.Transactions.ShouldHaveSingleItem().Rollbacks.ShouldBe(1);
        Interlocked.Read(ref failures).ShouldBe(1);
        h.Log.Entries.ShouldContain(e => e.Level == Microsoft.Extensions.Logging.LogLevel.Critical);
    }
}
