namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Security;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Options.DataSources;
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
    public async Task SubmitOnReplicaA_PollStatusAndResultsFromReplicaB_Succeeds()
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

        // Complete on Replica A, then poll results from Replica B.
        gate.SetResult();
        var finishedFromB = await _replicaB.GetStatusOrWaitAsync(
            initial.StatementId, AliceUser, AliceSid, TimeSpan.FromSeconds(5), DataSourceTransportFlags.Rest);

        finishedFromB.State.ShouldBe("FINISHED");
        finishedFromB.Columns.ShouldBe(["id", "name"]);
        finishedFromB.Data.ShouldNotBeNull();
        finishedFromB.Data.Count.ShouldBe(1);
        finishedFromB.Data[0][0].ShouldBe(7);
        finishedFromB.Data[0][1].ShouldBe("Widget");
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
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var cancelled = await _replicaB.CancelStatementAsync(submitted.StatementId, AliceUser, AliceSid);
        cancelled.ShouldBeTrue();

        await observedCancel.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var statusFromB = await _replicaB.GetStatusOrWaitAsync(
            submitted.StatementId, AliceUser, AliceSid, TimeSpan.Zero, DataSourceTransportFlags.Rest);
        statusFromB.State.ShouldBe("CANCELED");
    }
}
