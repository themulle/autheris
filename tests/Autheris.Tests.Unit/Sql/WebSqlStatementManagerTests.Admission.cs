namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using NSubstitute;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>Cost admission of submitted statements: the estimate source and the settlement of every admission.</summary>
public sealed partial class WebSqlStatementManagerTests
{
    private static Autheris.Application.Common.Quota.QueryCostAdmission AdmittedOutcome() =>
        new(Autheris.Application.Common.Quota.QueryCostOutcome.Admitted, "user",
            Autheris.Domain.Model.ClientQuotaPolicy.ForTier(Autheris.Domain.Model.ClientTier.Standard), 50, 100, 50, 0, null);

    [Fact]
    [Trait("Category", "Security")]
    public async Task MetadataStatementFailure_SettlesTheAdmissionOnce()
    {
        var quota = new CountingQueryCostQuota();
        // no discovery service in the scope: the Trino metadata emulation throws after the admission
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        var status = await manager.SubmitOrWaitAsync(
            new GovernedSqlQueryRequest("SHOW CATALOGS", Transport: SqlTransports.Trino), TestUser, TestOwner, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FAILED");
        quota.Admitted.ShouldBe(1);
        quota.Settled.ShouldBe(1);
    }

    [Fact]
    public async Task SuccessfulStatement_SettlesTheAdmissionOnce()
    {
        var quota = new CountingQueryCostQuota();
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        var status = await manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TimeSpan.FromSeconds(30));

        status.State.ShouldBe("FINISHED");
        quota.Settled.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SubmitThatFailsBeforeTheSessionStarts_SettlesTheAdmission()
    {
        WebSqlStatementManager? manager = null;
        // the manager is disposed while the submit is admitted: the session is never started
        var quota = new CountingQueryCostQuota(onAdmit: () => manager!.Dispose());
        manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        await Should.ThrowAsync<ObjectDisposedException>(() =>
            manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TimeSpan.FromSeconds(30)));

        quota.Admitted.ShouldBe(1);
        quota.Settled.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SubmitCostEstimate_UsesTheClientTokenPolicy_AndTheSharedAnalysis()
    {
        var quota = new CountingQueryCostQuota();
        var cache = new SqlStage1AnalysisCache();
        var engine = TrinoSqlEngine.FastSqlEngine.Default;
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, engine, new StubSqlExecutor(), cache),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        await manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1553"), TestUser, TestOwner, TimeSpan.FromSeconds(30));

        quota.LastEstimatedCost.ShouldBeGreaterThan(1);
        // the governed pipeline that runs next finds the analysis of the same text under the same token options
        cache.Count.ShouldBe(1);
        var cached = await cache.AnalyzeAsync(engine, "SELECT 1553", Autheris.Application.Sql.Policy.ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        cache.Count.ShouldBe(1);
        cached.StatementType.ShouldBe(TrinoSqlEngine.Analysis.SqlStatementType.Select);
    }

    [Fact]
    public async Task StatementRejectedByTheClientTokenPolicy_IsAdmittedAtTheMinimum_AndLeftToThePipeline()
    {
        var quota = new CountingQueryCostQuota();
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        // a JDBC metadata filter: the backslash escape is rejected by the client analysis, the Trino metadata emulation accepts it
        var status = await manager.SubmitOrWaitAsync(
            new GovernedSqlQueryRequest("SELECT table_name FROM system.jdbc.tables WHERE table_name LIKE 'o%' ESCAPE '\\'"),
            TestUser, TestOwner, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FINISHED");
        quota.LastEstimatedCost.ShouldBe(1);
        quota.Settled.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ParameterizedStatement_IsCostedFromTheTextThePipelineAnalyzes_NotAdmittedAtTheMinimum()
    {
        // the raw text with an @name placeholder does not parse; the governed pipeline analyses the normalized text. The estimate must come
        // from that text, or an expensive parameterized statement would run on an admission of 1 (the pipeline reuses the admission).
        const string Join = "SELECT * FROM a CROSS JOIN b CROSS JOIN c WHERE a.id = ";
        var literalQuota = new CountingQueryCostQuota();
        using (var literalManager = new WebSqlStatementManager(
            new StubScopeFactory(literalQuota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1)))
        {
            await literalManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest(Join + "1"), TestUser, TestOwner, TimeSpan.FromSeconds(30));
        }

        var quota = new CountingQueryCostQuota();
        var cache = new SqlStage1AnalysisCache();
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor(), cache),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        var parameters = new Dictionary<string, object?> { ["p"] = 1 };
        await manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest(Join + "@p", parameters), TestUser, TestOwner, TimeSpan.FromSeconds(30));

        literalQuota.LastEstimatedCost.ShouldBeGreaterThan(1);
        quota.LastEstimatedCost.ShouldBe(literalQuota.LastEstimatedCost);
        // the pipeline that runs next finds the analysis of exactly the text it analyses
        var normalized = GovernedSqlExecutionService.NormalizeClientParameters(Join + "@p", parameters, out _);
        cache.Count.ShouldBe(1);
        await cache.AnalyzeAsync(TrinoSqlEngine.FastSqlEngine.Default, normalized, Autheris.Application.Sql.Policy.ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        cache.Count.ShouldBe(1);
    }

    private async Task<(string StatementId, StubEpochStore Store, Autheris.Application.Governance.Caching.GovernanceEpochProvider Provider)> SubmitRunningStatementAsync(
        TaskCompletionSource<GovernedSqlResult> tcs, IReadOnlyDictionary<TableIdentifier, Autheris.Domain.Model.AsyncJobTablePolicySnapshot>? snapshots = null,
        string sql = "SELECT * FROM default.dbo.big_table", IEnumerable<TableIdentifier>? resolved = null, IReadOnlyList<Autheris.Application.Analytics.SemanticModelRead>? models = null)
    {
        var store = new StubEpochStore();
        var provider = new Autheris.Application.Governance.Caching.GovernanceEpochProvider(store);
        _serviceProvider.GetService(typeof(Autheris.Application.Governance.Caching.GovernanceEpochProvider)).Returns(provider);
        _serviceProvider.GetService(typeof(Autheris.Application.Common.Interfaces.IEpochValidationService)).Returns(_tableEpochs);
        var id = await SubmitStatementAsync(tcs, snapshots, sql, resolved, models);
        return (id, store, provider);
    }

    private async Task<string> SubmitStatementAsync(
        TaskCompletionSource<GovernedSqlResult> tcs, IReadOnlyDictionary<TableIdentifier, Autheris.Domain.Model.AsyncJobTablePolicySnapshot>? snapshots, string sql, IEnumerable<TableIdentifier>? resolved, IReadOnlyList<Autheris.Application.Analytics.SemanticModelRead>? models = null)
    {
        _serviceProvider.GetService(typeof(TrinoSqlEngine.ISqlEngine)).Returns(TrinoSqlEngine.FastSqlEngine.Default);
        var request = new GovernedSqlQueryRequest(sql);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, Arg.Any<CancellationToken>()).Returns(_ =>
        {
            if (models is not null) TablePolicySnapshots.ReportModels(() => models);
            if (snapshots is not null) TablePolicySnapshots.Report(() => snapshots, resolved ?? snapshots.Keys, models?.Select(static m => m.Table));
            started.TrySetResult();
            return tcs.Task;
        });

        var running = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TimeSpan.FromMilliseconds(50));
        running.State.ShouldBe("RUNNING");
        // The state of the governance data is recorded before the execution: a test that changes it afterwards needs a started execution.
        await started.Task.WaitAsync(TimeSpan.FromSeconds(30));
        tcs.SetResult(new GovernedSqlResult(request.Sql, ["val"], [new Dictionary<string, object?> { ["val"] = 42 }], 1, 5));
        return running.StatementId;
    }

    [Fact]
    public async Task CancelOfAFinishedStatement_KeepsItsOutcome()
    {
        var (id, _, _) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>());
        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");

        await _manager.CancelStatementAsync(id, TestUser, TestOwner);

        (await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30))).State.ShouldBe("FINISHED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FinishedStatement_IsNotServedAfterTheGovernanceEpochChanged()
    {
        var (id, store, provider) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>());

        store.Epoch = 2;
        provider.InvalidateAll();
        var status = await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30));

        status.State.ShouldBe("FAILED");
        status.Data.ShouldBeNull();
        status.Failure!.Kind.ShouldBe(Autheris.Application.Sql.Errors.SqlFailureKind.PolicyDenied);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FinishedStatement_IsNotServedToTheSameUserWithOtherRolesOrScopes()
    {
        var (id, _, _) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>());
        var narrowed = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "user-abc"), new Claim(ClaimTypes.Name, "Alice"), new Claim("scope", "read:orders")], "TestAuth"));

        var status = await _manager.GetStatusOrWaitAsync(id, narrowed, TestOwner, TimeSpan.FromSeconds(30));

        status.State.ShouldBe("FAILED");
        status.Data.ShouldBeNull();
    }

    [Fact]
    public async Task FinishedStatement_IsServedWhileEpochAndPrivilegesAreUnchanged()
    {
        var (id, _, _) = await SubmitRunningStatementAsync(new TaskCompletionSource<GovernedSqlResult>());

        var status = await _manager.GetStatusOrWaitAsync(id, TestUser, TestOwner, TimeSpan.FromSeconds(30));

        status.State.ShouldBe("FINISHED");
        status.Data![0][0].ShouldBe(42);
    }

    private sealed class CountingQueryCostQuota(Action? onAdmit = null) : Autheris.Application.Common.Quota.IQueryCostQuota
    {
        private int _admitted;
        private int _settled;

        public int Admitted => Volatile.Read(ref _admitted);

        public int Settled => Volatile.Read(ref _settled);

        public int LastEstimatedCost { get; private set; }

        public Task<Autheris.Application.Common.Quota.QueryCostAdmission> AdmitAsync(Autheris.Application.Common.Quota.QueryCostRequest request, CancellationToken ct)
        {
            Interlocked.Increment(ref _admitted);
            LastEstimatedCost = request.EstimatedCost;
            onAdmit?.Invoke();
            return Task.FromResult(AdmittedOutcome());
        }

        public Task<Autheris.Domain.Model.CostQuotaResult?> SettleAsync(Autheris.Application.Common.Quota.QueryCostAdmission admission, int actualCost, CancellationToken ct)
        {
            if (admission.TryMarkSettled())
            {
                Interlocked.Increment(ref _settled);
            }

            return Task.FromResult<Autheris.Domain.Model.CostQuotaResult?>(null);
        }

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class StubEpochStore : Autheris.Application.Governance.Caching.IGovernanceEpochStore
    {
        public long Epoch { get; set; } = 1;

        public Task<long> GetEpochAsync(CancellationToken ct = default) => Task.FromResult(Epoch);

        public Task<long> BumpEpochAsync(CancellationToken ct = default) => Task.FromResult(++Epoch);
    }
}
