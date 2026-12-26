namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Security;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Options.DataSources;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class WebSqlStatementClusterTests : IDisposable
{
    private static readonly Sid AliceSid = new("S-1-5-21-ALICE");
    private static readonly Sid BobSid = new("S-1-5-21-BOB");
    private static readonly ClaimsPrincipal AliceUser = new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, AliceSid.Value)], "TestAuth"));
    private static readonly ClaimsPrincipal BobUser = new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, BobSid.Value)], "TestAuth"));

    private readonly InMemoryClusterStateProvider _clusterState = new();
    private readonly IGovernedSqlExecutionService _sqlReplicaA = Substitute.For<IGovernedSqlExecutionService>();
    private readonly IGovernedSqlExecutionService _sqlReplicaB = Substitute.For<IGovernedSqlExecutionService>();
    private readonly WebSqlStatementManager _replicaA;
    private readonly WebSqlStatementManager _replicaB;

    public WebSqlStatementClusterTests()
    {
        _replicaA = CreateManager(_sqlReplicaA, _clusterState);
        _replicaB = CreateManager(_sqlReplicaB, _clusterState);
    }

    public void Dispose()
    {
        _replicaA.Dispose();
        _replicaB.Dispose();
    }

    private static WebSqlStatementManager CreateManager(IGovernedSqlExecutionService sqlService, IDistributedClusterStateProvider clusterState)
    {
        var gate = Substitute.For<IDataSourceTransportGate>();
        gate.CheckedSources.Returns([]);

        var provider = Substitute.For<IServiceProvider>();
        provider.GetService(typeof(IGovernedSqlExecutionService)).Returns(sqlService);
        provider.GetService(typeof(IDataSourceTransportGate)).Returns(gate);

        var scope = Substitute.For<IServiceScope>();
        scope.ServiceProvider.Returns(provider);

        var scopeFactory = Substitute.For<IServiceScopeFactory>();
        scopeFactory.CreateScope().Returns(scope);

        var store = new WebSqlStatementClusterStore(
            clusterState,
            TimeSpan.FromMinutes(5),
            NullLogger<WebSqlStatementClusterStore>.Instance);

        return new WebSqlStatementManager(
            scopeFactory,
            NullLogger<WebSqlStatementManager>.Instance,
            clusterStore: store);
    }

    [Fact]
    public async Task SubmitOnReplicaA_PollFromReplicaB_SeesRunningThenAnswersResultNodeLocal()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var request = new GovernedSqlQueryRequest("SELECT id, name FROM sales.orders");

        _sqlReplicaA.ExecuteQueryBufferedAsync(request, AliceUser, Arg.Any<CancellationToken>())
            .Returns(async _ =>
            {
                await gate.Task;
                return new GovernedSqlResult(
                    OriginalSql: request.Sql,
                    Columns: ["id", "name"],
                    Rows: [new Dictionary<string, object?> { ["id"] = 7, ["name"] = "Widget" }],
                    RowCount: 1,
                    ElapsedMilliseconds: 12);
            });

        var initial = await _replicaA.SubmitOrWaitAsync(
            request, AliceUser, AliceSid, TimeSpan.Zero, DataSourceTransportFlags.Rest);
        initial.State.ShouldBe("RUNNING");

        // Poll from Replica B while still running.
        var runningFromB = await _replicaB.GetStatusOrWaitAsync(
            initial.StatementId, AliceUser, AliceSid, TimeSpan.Zero, DataSourceTransportFlags.Rest);
        runningFromB.State.ShouldBe("RUNNING");

        // Complete on Replica A: the rows stay on Replica A, so Replica B answers a defined failure without data.
        gate.SetResult();
        var finishedFromB = await _replicaB.GetStatusOrWaitAsync(
            initial.StatementId, AliceUser, AliceSid, TimeSpan.FromSeconds(30), DataSourceTransportFlags.Rest);

        finishedFromB.State.ShouldBe("FAILED");
        finishedFromB.Data.ShouldBeNull();
        finishedFromB.Failure.ShouldNotBeNull();
        finishedFromB.Failure.Kind.ShouldBe(SqlFailureKind.Unavailable);
        finishedFromB.Failure.Code.ShouldBe(WebSqlStatementClusterStore.ResultNodeLocalCode);

        // The owning replica still serves the rows.
        var finishedFromA = await _replicaA.GetStatusOrWaitAsync(
            initial.StatementId, AliceUser, AliceSid, TimeSpan.FromSeconds(30), DataSourceTransportFlags.Rest);
        finishedFromA.State.ShouldBe("FINISHED");
        finishedFromA.Data.ShouldNotBeNull();
        finishedFromA.Data.Count.ShouldBe(1);
        finishedFromA.Data[0][1].ShouldBe("Widget");
    }

    [Fact]
    public async Task SlowRunningWrite_NeverReplacesTheTerminalRecord()
    {
        var writes = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var runningWriteStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRunningWrite = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseExecution = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var inner = new InMemoryClusterStateProvider();
        var state = new GatedClusterState(inner, async record =>
        {
            if (record.Status.State == "RUNNING")
            {
                runningWriteStarted.TrySetResult();
                await releaseRunningWrite.Task;
            }

            writes.Enqueue(record.Status.State);
        });
        var manager = CreateManager(_sqlReplicaA, state);
        var request = new GovernedSqlQueryRequest("SELECT id FROM sales.orders");
        _sqlReplicaA.ExecuteQueryBufferedAsync(request, AliceUser, Arg.Any<CancellationToken>())
            .Returns(async _ =>
            {
                await releaseExecution.Task;
                return new GovernedSqlResult(request.Sql, ["id"], [], 0, 3);
            });

        var submit = manager.SubmitOrWaitAsync(request, AliceUser, AliceSid, TimeSpan.FromSeconds(30), DataSourceTransportFlags.Rest);
        await runningWriteStarted.Task.WaitAsync(TimeSpan.FromSeconds(30));

        // the execution is allowed to finish while the RUNNING write is still pending; whether its terminal write can overtake is what is checked
        releaseExecution.SetResult();
        await Eventually.WaitAsync(() => writes.Contains("FINISHED"), TimeSpan.FromSeconds(2));
        releaseRunningWrite.SetResult();

        var submitted = await submit;
        submitted.State.ShouldBe("FINISHED");
        (await Eventually.WaitAsync(() => writes.Contains("FINISHED"), TimeSpan.FromSeconds(30))).ShouldBeTrue();
        writes.ToArray().ShouldBe(["RUNNING", "FINISHED"]);
        (await inner.GetAsync<WebSqlStatementClusterRecord>("websql:stmt:" + submitted.StatementId))!.Status.State.ShouldBe("FINISHED");
        manager.Dispose();
    }

    [Fact]
    public async Task PollFromReplicaB_OfFinishedStatementWithoutRows_AnswersFinishedWithColumns()
    {
        var request = new GovernedSqlQueryRequest("SELECT id FROM sales.orders WHERE 1 = 0");
        _sqlReplicaA.ExecuteQueryBufferedAsync(request, AliceUser, Arg.Any<CancellationToken>())
            .Returns(new GovernedSqlResult(request.Sql, ["id"], [], 0, 3));

        var status = await _replicaA.SubmitOrWaitAsync(
            request, AliceUser, AliceSid, TimeSpan.FromSeconds(5), DataSourceTransportFlags.Rest);
        status.State.ShouldBe("FINISHED");

        var fromB = await _replicaB.GetStatusOrWaitAsync(
            status.StatementId, AliceUser, AliceSid, TimeSpan.Zero, DataSourceTransportFlags.Rest);

        fromB.State.ShouldBe("FINISHED");
        fromB.Columns.ShouldBe(["id"]);
        fromB.Data.ShouldNotBeNull();
        fromB.Data.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FinishedStatement_ClusterRecord_HoldsNoResultValues()
    {
        var request = new GovernedSqlQueryRequest("SELECT secret FROM hr.salaries");
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        for (var i = 0; i < 2_000; i++)
        {
            rows.Add(new Dictionary<string, object?> { ["secret"] = $"row-value-{i:D5}", ["amount"] = 1234567890123456789.123456789m });
        }

        _sqlReplicaA.ExecuteQueryBufferedAsync(request, AliceUser, Arg.Any<CancellationToken>())
            .Returns(new GovernedSqlResult(request.Sql, ["secret", "amount"], rows, rows.Count, 4));

        var status = await _replicaA.SubmitOrWaitAsync(
            request, AliceUser, AliceSid, TimeSpan.FromSeconds(5), DataSourceTransportFlags.Rest);
        status.State.ShouldBe("FINISHED");
        status.Data!.Count.ShouldBe(2_000);

        var raw = await _clusterState.GetAsync<System.Text.Json.JsonElement>($"websql:stmt:{status.StatementId}");
        var json = raw.GetRawText();
        json.ShouldNotContain("row-value-");
        json.ShouldNotContain("1234567890123456789");
        raw.GetProperty("Status").GetProperty("Data").ValueKind.ShouldBe(System.Text.Json.JsonValueKind.Null);
        raw.GetProperty("RowCount").GetInt32().ShouldBe(2_000);

        // The record size does not depend on the result size.
        json.Length.ShouldBeLessThan(2_048);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ClusterStore_SaveAsync_StripsRowsAndExceptionDetails()
    {
        var store = new WebSqlStatementClusterStore(_clusterState, TimeSpan.FromMinutes(5), NullLogger<WebSqlStatementClusterStore>.Instance);
        var failure = new SqlFailure(SqlFailureKind.InvalidQuery, "fixed message", "SYNTAX_ERROR", Exception: new InvalidOperationException("raw value 'top-secret'"));
        var status = new StatementExecutionStatus(
            "stmt-1", "FINISHED", ["c"], [new object?[] { "top-secret" }], 5, Failure: failure);

        await store.SaveAsync(new WebSqlStatementClusterRecord("stmt-1", AliceSid.Value, DataSourceTransportFlags.Rest, [], status, DateTimeOffset.UtcNow));

        var raw = (await _clusterState.GetAsync<System.Text.Json.JsonElement>("websql:stmt:stmt-1")).GetRawText();
        raw.ShouldNotContain("top-secret");

        var record = await store.GetAsync("stmt-1");
        record.ShouldNotBeNull();
        record.RowCount.ShouldBe(1);
        record.Status.Data.ShouldBeNull();
        record.Status.Failure!.Exception.ShouldBeNull();
        record.Status.Failure.FixedMessage.ShouldBe("fixed message");
    }

    [Fact]
    public async Task SingleNode_FinishedStatements_DoNotAccumulateRowsInClusterState()
    {
        var request = new GovernedSqlQueryRequest("SELECT payload FROM big.table");
        var payload = new string('x', 64 * 1024);
        _sqlReplicaA.ExecuteQueryBufferedAsync(request, AliceUser, Arg.Any<CancellationToken>())
            .Returns(_ => new GovernedSqlResult(request.Sql, ["payload"], [new Dictionary<string, object?> { ["payload"] = payload }], 1, 1));

        for (var i = 0; i < 5; i++)
        {
            var status = await _replicaA.SubmitOrWaitAsync(
                request, AliceUser, AliceSid, TimeSpan.FromSeconds(5), DataSourceTransportFlags.Rest);
            status.State.ShouldBe("FINISHED");

            var raw = await _clusterState.GetAsync<System.Text.Json.JsonElement>($"websql:stmt:{status.StatementId}");
            raw.GetRawText().Length.ShouldBeLessThan(2_048);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GetStatusAndCancelFromReplicaB_WithWrongOwner_FailsClosedZeroIdor()
    {
        var request = new GovernedSqlQueryRequest("SELECT 1");
        _sqlReplicaA.ExecuteQueryBufferedAsync(request, AliceUser, Arg.Any<CancellationToken>())
            .Returns(new GovernedSqlResult(request.Sql, ["c"], [new Dictionary<string, object?> { ["c"] = 1 }], 1, 5));

        var status = await _replicaA.SubmitOrWaitAsync(
            request, AliceUser, AliceSid, TimeSpan.FromSeconds(2), DataSourceTransportFlags.Rest);

        await Should.ThrowAsync<SecurityException>(() =>
            _replicaB.GetStatusOrWaitAsync(status.StatementId, BobUser, BobSid, TimeSpan.Zero, DataSourceTransportFlags.Rest));

        await Should.ThrowAsync<SecurityException>(() =>
            _replicaB.CancelStatementAsync(status.StatementId, BobUser, BobSid));
    }

    [Fact]
    public async Task CancelFromReplicaB_CancelsExecutionOnReplicaA()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var observedCancel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var request = new GovernedSqlQueryRequest("SELECT pg_sleep(60)");

        _sqlReplicaA.ExecuteQueryBufferedAsync(request, AliceUser, Arg.Any<CancellationToken>())
            .Returns(async call =>
            {
                var token = call.Arg<CancellationToken>();
                started.TrySetResult();
                var waitForCancel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var registration = token.Register(() => waitForCancel.TrySetCanceled(token));
                try
                {
                    await waitForCancel.Task.WaitAsync(TimeSpan.FromSeconds(30));
                }
                catch (OperationCanceledException)
                {
                    observedCancel.TrySetResult();
                    throw;
                }

                return new GovernedSqlResult(request.Sql, [], [], 0, 1);
            });

        var submitted = await _replicaA.SubmitOrWaitAsync(
            request, AliceUser, AliceSid, TimeSpan.Zero, DataSourceTransportFlags.Rest);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(30));

        var cancelled = await _replicaB.CancelStatementAsync(submitted.StatementId, AliceUser, AliceSid);
        cancelled.ShouldBeTrue();

        await observedCancel.Task.WaitAsync(TimeSpan.FromSeconds(30));

        var statusFromB = await _replicaB.GetStatusOrWaitAsync(
            submitted.StatementId, AliceUser, AliceSid, TimeSpan.Zero, DataSourceTransportFlags.Rest);
        statusFromB.State.ShouldBe("CANCELED");
    }

    /// <summary>Forwards to an in-memory provider; the write of a statement record waits for <c>beforeStatementWrite</c>.</summary>
    private sealed class GatedClusterState(InMemoryClusterStateProvider inner, Func<WebSqlStatementClusterRecord, Task> beforeStatementWrite) : IDistributedClusterStateProvider
    {
        public ValueTask<T?> GetAsync<T>(string key, CancellationToken ct = default) => inner.GetAsync<T>(key, ct);

        public async ValueTask SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
        {
            if (value is WebSqlStatementClusterRecord record)
            {
                await beforeStatementWrite(record);
            }

            await inner.SetAsync(key, value, ttl, ct);
        }

        public ValueTask<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) => inner.SetIfNotExistsAsync(key, value, ttl, ct);

        public ValueTask<bool> RemoveAsync(string key, CancellationToken ct = default) => inner.RemoveAsync(key, ct);

        public ValueTask<long?> IncrementAsync(string key, long delta, TimeSpan ttl, CancellationToken ct = default) => inner.IncrementAsync(key, delta, ttl, ct);

        public ValueTask<(BudgetConsumeOutcome Outcome, long ConsumedAfter)> TryConsumeBudgetAsync(string key, long cost, long limit, TimeSpan ttl, CancellationToken ct = default) =>
            inner.TryConsumeBudgetAsync(key, cost, limit, ttl, ct);

        public ValueTask PublishEventAsync<T>(string channel, T payload, CancellationToken ct = default) => inner.PublishEventAsync(channel, payload, ct);

        public IAsyncDisposable SubscribeAsync<T>(string channel, Func<T, ValueTask> handler, CancellationToken ct = default) => inner.SubscribeAsync(channel, handler, ct);

        public ValueTask<IAsyncDisposable?> TryAcquireLockAsync(string resourceKey, TimeSpan expiry, CancellationToken ct = default) => inner.TryAcquireLockAsync(resourceKey, expiry, ct);

        public ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default) => inner.TryAcquireLeaseAsync(resourceKey, ttl, ct);

        public ValueTask<bool?> TryAcquireSlotAsync(string setKey, string member, int limit, TimeSpan ttl, CancellationToken ct = default) => inner.TryAcquireSlotAsync(setKey, member, limit, ttl, ct);

        public ValueTask<bool> RenewSlotAsync(string setKey, string member, TimeSpan ttl, CancellationToken ct = default) => inner.RenewSlotAsync(setKey, member, ttl, ct);

        public ValueTask ReleaseSlotAsync(string setKey, string member, CancellationToken ct = default) => inner.ReleaseSlotAsync(setKey, member, ct);
    }
}
