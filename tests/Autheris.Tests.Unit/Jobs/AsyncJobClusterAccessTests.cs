#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Jobs;

using System;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>WP-ARC-A-12: async job records shared across replicas through the cluster state.</summary>
public sealed class AsyncJobClusterAccessTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "autheris-a12c-" + Guid.NewGuid().ToString("N"));
    private readonly InMemoryAuditLogRepository _auditA = new();
    private readonly InMemoryAuditLogRepository _auditB = new();
    private readonly FakeTimeProvider _time = new(DateTimeOffset.Parse("2026-10-14T10:00:00Z"));
    private readonly InMemoryClusterStateProvider _state;
    private readonly TenantId _tenant = new("t");

    public AsyncJobClusterAccessTests()
    {
        Directory.CreateDirectory(_root);
        _state = new InMemoryClusterStateProvider(_time);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch { }
    }

    private AsyncQueryJobManager Node(
        IAuditLogRepository audit,
        string name,
        IDistributedClusterStateProvider? state = null,
        bool shared = false,
        string? scratch = null,
        int maxTimeout = 900)
    {
        var env = new TestHostEnvironment { ContentRootPath = Path.Combine(_root, name) };
        return new AsyncQueryJobManager(
            audit,
            environment: env,
            jobOptions: Options.Create(new AsyncJobOptions { ScratchDirectory = scratch ?? Path.Combine(_root, name, "scratch"), SharedScratchDirectory = shared, MaxTimeoutSeconds = maxTimeout }),
            clusterState: state ?? _state,
            topology: new ClusterStateTopology(ClusterStateMode.External),
            node: new AsyncJobNodeIdentity(),
            timeProvider: _time);
    }

    private static ClaimsPrincipal User(string sid = "alice", string tenant = "t") => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, sid), new Claim("sub", sid), new Claim("tenant_id", tenant)], "Test"));

    private async Task<AsyncJobDescriptor> SubmitAsync(AsyncQueryJobManager node, string query = "SELECT secret_column FROM x")
        => await node.SubmitJobAsync(new AsyncQueryJobRequest(query), User(), _tenant);

    [Fact]
    public async Task JobSubmittedOnNodeA_StatusVisibleOnNodeB()
    {
        var a = Node(_auditA, "a");
        var b = Node(_auditB, "b");
        var job = await SubmitAsync(a);

        var seen = await b.GetJobAsync(job.JobId, _tenant, "alice");

        seen.ShouldNotBeNull();
        seen.State.ShouldBe(AsyncJobState.Queued);
        seen.Query.ShouldBeEmpty();
        seen.ResultFilePath.ShouldBeNull();
    }

    [Fact]
    public async Task NodeB_ForeignOwner_Returns404_AndAuditsDeny()
    {
        var a = Node(_auditA, "a");
        var b = Node(_auditB, "b");
        var job = await SubmitAsync(a);

        var seen = await b.GetJobAsync(job.JobId, _tenant, "mallory");

        seen.ShouldBeNull();
        _auditB.Entries.Count(e => e.EventType == AuditEventTypes.AsyncJobAccessDenied && e.Decision == "DENY" && e.ActorSid.Value == "mallory").ShouldBe(1);
    }

    [Fact]
    public async Task NodeB_ForeignTenant_Returns404()
    {
        var a = Node(_auditA, "a");
        var b = Node(_auditB, "b");
        var job = await SubmitAsync(a);

        (await b.GetJobAsync(job.JobId, new TenantId("other-tenant"), "alice")).ShouldBeNull();
    }

    [Fact]
    public async Task NodeB_DescriptorAbsent_ReturnsNull()
    {
        var b = Node(_auditB, "b");

        (await b.GetJobAsync(Guid.NewGuid().ToString("D"), _tenant, "alice")).ShouldBeNull();
        (await b.GetJobAsync("not-a-guid", _tenant, "alice")).ShouldBeNull();
    }

    private IDistributedClusterStateProvider ThrowingState(bool onGet = true, bool onSet = true) =>
        new DelegatingClusterStateProvider(_state)
        {
            OnGet = onGet ? _ => throw new ClusterStateUnavailableException() : null,
            OnSet = onSet ? _ => throw new ClusterStateUnavailableException() : null
        };

    [Fact]
    public async Task NodeB_StateUnavailable_Throws()
    {
        var b = Node(_auditB, "b", ThrowingState());

        await Should.ThrowAsync<ClusterStateUnavailableException>(
            () => b.GetJobAsync(Guid.NewGuid().ToString("D"), _tenant, "alice"));
        await Should.ThrowAsync<ClusterStateUnavailableException>(
            () => b.GetJobResultStreamAsync(Guid.NewGuid().ToString("D"), _tenant, "alice"));
    }

    [Fact]
    public async Task Submit_StateUnavailable_FailsClosed_NothingQueued()
    {
        var a = Node(_auditA, "a", ThrowingState(onGet: false));

        await Should.ThrowAsync<ClusterStateUnavailableException>(() => SubmitAsync(a));

        a.Reader.TryRead(out _).ShouldBeFalse();
        _auditA.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Submit_StateUnavailable_DoesNotCountAgainstTenantCap()
    {
        var throwing = Node(_auditA, "a", ThrowingState(onGet: false));
        for (var i = 0; i < 3; i++)
        {
            await Should.ThrowAsync<ClusterStateUnavailableException>(() => SubmitAsync(throwing));
        }

        // The failed submits left no local entry behind.
        var healthy = Node(_auditA, "a2");
        (await SubmitAsync(healthy)).State.ShouldBe(AsyncJobState.Queued);
    }

    [Fact]
    public async Task ClusterRecord_ContainsNoQueryAndNoAbsolutePath()
    {
        var a = Node(_auditA, "a");
        var job = await SubmitAsync(a, "SELECT secret_column FROM x");
        var file = Path.Combine(a.ScratchDirectory, "t", $"{job.JobId}.json");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "[]");
        await a.TryTransitionAsync(job with { State = AsyncJobState.Completed, CompletedAt = _time.GetUtcNow(), ResultFilePath = file }, CancellationToken.None);

        var record = await _state.GetAsync<AsyncJobClusterRecord>($"asyncjob:t:{job.JobId}");

        record.ShouldNotBeNull();
        record.State.ShouldBe(AsyncJobState.Completed);
        record.ResultFileName.ShouldBe($"{job.JobId}.json");
        var json = JsonSerializer.Serialize(record);
        json.ShouldNotContain("secret_column");
        json.ShouldNotContain(_root);
        json.ShouldNotContain("/");
    }

    private async Task<(AsyncQueryJobManager A, AsyncQueryJobManager B, AsyncJobDescriptor Job)> CompletedOnAAsync(bool shared)
    {
        var sharedDir = Path.Combine(_root, "shared");
        var a = Node(_auditA, "a", shared: shared, scratch: shared ? sharedDir : null);
        var b = Node(_auditB, "b", shared: shared, scratch: shared ? sharedDir : null);
        var job = await SubmitAsync(a);
        var file = Path.Combine(a.ScratchDirectory, "t", $"{job.JobId}.json");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "[{\"id\":1}]");
        await a.TryTransitionAsync(job with { State = AsyncJobState.Completed, CompletedAt = _time.GetUtcNow(), ResultFilePath = file }, CancellationToken.None);
        return (a, b, job);
    }

    [Fact]
    public async Task NodeB_ResultWithoutSharedScratch_ThrowsResultUnavailable()
    {
        var (_, b, job) = await CompletedOnAAsync(shared: false);

        var ex = await Should.ThrowAsync<AsyncJobResultUnavailableException>(() => b.GetJobResultStreamAsync(job.JobId, _tenant, "alice"));
        ex.ErrorCode.ShouldBe("ASYNC_JOB_RESULT_NODE_LOCAL");
    }

    [Fact]
    public async Task SharedScratch_ResultServedFromNodeB()
    {
        var (_, b, job) = await CompletedOnAAsync(shared: true);

        await using var stream = (await b.GetJobResultStreamAsync(job.JobId, _tenant, "alice"))!;
        using var reader = new StreamReader(stream);
        (await reader.ReadToEndAsync()).ShouldBe("[{\"id\":1}]");
    }

    [Fact]
    public async Task TamperedRecordFileName_IsRejected()
    {
        var (_, b, job) = await CompletedOnAAsync(shared: true);
        var record = (await _state.GetAsync<AsyncJobClusterRecord>($"asyncjob:t:{job.JobId}"))!;
        var outside = Path.Combine(_root, "outside-secret.json");
        File.WriteAllText(outside, "secret");

        foreach (var tampered in new[] { "../../outside-secret.json", "..\\outside-secret.json", "other-id.json", $"{job.JobId}.exe", Path.Combine(_root, "outside-secret.json") })
        {
            await _state.SetAsync($"asyncjob:t:{job.JobId}", record with { ResultFileName = tampered }, TimeSpan.FromHours(1));
            await Should.ThrowAsync<GatewaySecurityException>(() => b.GetJobResultStreamAsync(job.JobId, _tenant, "alice"));
        }

        _auditB.Entries.ShouldContain(e => e.EventType == AuditEventTypes.AsyncJobDownloaded && e.Decision == "DENY");
    }

    [Fact]
    public async Task OwnerNodeLost_StatusReportsFailedAfterDeadline()
    {
        var a = Node(_auditA, "a");
        var b = Node(_auditB, "b");
        var job = await SubmitAsync(a);

        (await b.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldBe(AsyncJobState.Queued);

        _time.Advance(TimeSpan.FromSeconds(900 + 61));
        var lost = await b.GetJobAsync(job.JobId, _tenant, "alice");

        lost!.State.ShouldBe(AsyncJobState.Failed);
        lost.ErrorMessage.ShouldBe("job owner node lost");
    }

    [Fact]
    public async Task Sweeper_StateUnavailable_DeletesOnlyByAge()
    {
        var node = Node(_auditA, "a", ThrowingState(), maxTimeout: 60);
        var recent = PlaceFile(node, TimeSpan.FromMinutes(10));
        var ancient = PlaceFile(node, TimeSpan.FromHours(30));

        await node.SweepOrphanedScratchFilesAsync(CancellationToken.None);

        File.Exists(recent).ShouldBeTrue("with the state unavailable only the retention age deletes");
        File.Exists(ancient).ShouldBeFalse();
    }

    [Fact]
    public async Task Sweeper_ClusterRecordExists_KeepsFile()
    {
        var a = Node(_auditA, "a", maxTimeout: 60);
        var b = Node(_auditB, "b", scratch: a.ScratchDirectory, maxTimeout: 60);
        var job = await SubmitAsync(a);
        var path = PlaceFile(b, TimeSpan.FromMinutes(10), job.JobId);
        var orphan = PlaceFile(b, TimeSpan.FromMinutes(10));

        await b.SweepOrphanedScratchFilesAsync(CancellationToken.None);

        File.Exists(path).ShouldBeTrue();
        File.Exists(orphan).ShouldBeFalse();
    }

    private static string PlaceFile(AsyncQueryJobManager node, TimeSpan age, string? id = null)
    {
        var dir = Path.Combine(node.ScratchDirectory, "t");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, $"{id ?? Guid.NewGuid().ToString("D")}.json");
        File.WriteAllText(path, "[]");
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow - age);
        return path;
    }

    [Fact]
    public void ClusterWideTopology_WithoutStateProvider_ThrowsAtConstruction()
    {
        var env = new TestHostEnvironment { ContentRootPath = _root };

        Should.Throw<InvalidOperationException>(() => new AsyncQueryJobManager(
            _auditA, environment: env, topology: new ClusterStateTopology(ClusterStateMode.External)));
    }

    // ---- cross-node cancel ----

    private async Task<(AsyncQueryJobBackgroundWorker Worker, TaskCompletionSource<CancellationToken> Token)> StartWorkerAsync(AsyncQueryJobManager node)
    {
        var tokenSeen = new TaskCompletionSource<CancellationToken>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sql = new StubGovernedSqlExecutionService
        {
            OnBuffered = async (req, _, _, ct) =>
            {
                tokenSeen.TrySetResult(ct);
                await Autheris.Tests.Common.Hang.UntilCancelledAsync(ct);
                return AsyncJobWorkerConcurrencyTests.EmptyResult();
            }
        };
        var worker = new AsyncQueryJobBackgroundWorker(
            node, node, AsyncJobWorkerConcurrencyTests.Scopes(sql), new InMemoryAuditLogRepository(),
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance,
            clusterState: _state, topology: new ClusterStateTopology(ClusterStateMode.External));
        await worker.StartAsync(CancellationToken.None);
        return (worker, tokenSeen);
    }

    [Fact]
    public async Task CancelOnNodeB_CancelsRunningJobOnNodeA()
    {
        var a = Node(_auditA, "a");
        var b = Node(_auditB, "b");
        var (worker, token) = await StartWorkerAsync(a);
        var job = await SubmitAsync(a);
        var ct = await token.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var ownerNode = (await _state.GetAsync<AsyncJobClusterRecord>($"asyncjob:t:{job.JobId}"))!.OwnerNodeId;

        (await b.CancelJobAsync(job.JobId, _tenant, "alice")).ShouldBeTrue();

        ct.IsCancellationRequested.ShouldBeTrue("the owner node must stop the running query");
        (await a.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldBe(AsyncJobState.Cancelled);
        var record = (await _state.GetAsync<AsyncJobClusterRecord>($"asyncjob:t:{job.JobId}"))!;
        record.State.ShouldBe(AsyncJobState.Cancelled);
        record.OwnerNodeId.ShouldBe(ownerNode);
        _auditB.Entries.Count(e => e.EventType == AuditEventTypes.AsyncJobCancelled && e.Decision == "ALLOW").ShouldBe(1);
        await worker.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task CancelOnNodeB_ForeignOwner_IsDeniedAndAudited()
    {
        var a = Node(_auditA, "a");
        var b = Node(_auditB, "b");
        var job = await SubmitAsync(a);

        (await b.CancelJobAsync(job.JobId, _tenant, "mallory")).ShouldBeFalse();

        (await _state.GetAsync<AsyncJobClusterRecord>($"asyncjob:t:{job.JobId}"))!.State.ShouldBe(AsyncJobState.Queued);
        _auditB.Entries.Count(e => e.EventType == AuditEventTypes.AsyncJobAccessDenied && e.Decision == "DENY").ShouldBe(1);
    }

    [Fact]
    public async Task CancelSignal_ForeignOwner_IsIgnoredByOwner()
    {
        var a = Node(_auditA, "a");
        var (worker, token) = await StartWorkerAsync(a);
        var job = await SubmitAsync(a);
        var ct = await token.Task.WaitAsync(TimeSpan.FromSeconds(10));

        await _state.PublishEventAsync("asyncjob:cancel", new AsyncJobCancelSignal("t", job.JobId, "mallory"));
        await _state.PublishEventAsync("asyncjob:cancel", new AsyncJobCancelSignal("other-tenant", job.JobId, "alice"));

        ct.IsCancellationRequested.ShouldBeFalse();
        (await a.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldBe(AsyncJobState.Running);

        // A signal without a cancel tombstone in the shared state is only a hint and changes nothing.
        await _state.PublishEventAsync("asyncjob:cancel", new AsyncJobCancelSignal("t", job.JobId, "alice"));
        ct.IsCancellationRequested.ShouldBeFalse();

        // With the tombstone in place the owner's signal does cancel.
        await _state.SetAsync($"asyncjob:t:{job.JobId}:cancel", new AsyncJobCancelTombstone("t", job.JobId, "alice", _time.GetUtcNow()), TimeSpan.FromHours(1));
        await _state.PublishEventAsync("asyncjob:cancel", new AsyncJobCancelSignal("t", job.JobId, "alice"));
        ct.IsCancellationRequested.ShouldBeTrue();
        await worker.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task LateCompletionOnOwner_DoesNotOverwriteRemoteCancel()
    {
        var a = Node(_auditA, "a");
        var b = Node(_auditB, "b");
        var job = await SubmitAsync(a);
        (await b.CancelJobAsync(job.JobId, _tenant, "alice")).ShouldBeTrue();
        var file = Path.Combine(a.ScratchDirectory, "t", $"{job.JobId}.json");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "[]");

        var accepted = await a.TryTransitionAsync(job with { State = AsyncJobState.Completed, ResultFilePath = file }, CancellationToken.None);

        accepted.ShouldBeFalse();
        File.Exists(file).ShouldBeFalse();
        (await a.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldBe(AsyncJobState.Cancelled);
        (await _state.GetAsync<AsyncJobClusterRecord>($"asyncjob:t:{job.JobId}"))!.State.ShouldBe(AsyncJobState.Cancelled);
    }

    // ---- review findings (M1) ----

    [Fact]
    public async Task RemoteCancelWhileQueued_SignalNeverDelivered_WorkerDoesNotRunJob()
    {
        var a = Node(_auditA, "a");
        var b = Node(_auditB, "b");
        var job = await SubmitAsync(a);
        // No worker (hence no subscriber) runs on A yet: the pub/sub signal is lost.
        (await b.CancelJobAsync(job.JobId, _tenant, "alice")).ShouldBeTrue();

        var sqlCalls = 0;
        var sql = new StubGovernedSqlExecutionService
        {
            OnBuffered = (_, _, _, _) => { Interlocked.Increment(ref sqlCalls); return Task.FromResult(AsyncJobWorkerConcurrencyTests.EmptyResult()); }
        };
        var worker = new AsyncQueryJobBackgroundWorker(
            a, a, AsyncJobWorkerConcurrencyTests.Scopes(sql), new InMemoryAuditLogRepository(),
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance,
            clusterState: _state, topology: new ClusterStateTopology(ClusterStateMode.External));
        await worker.StartAsync(CancellationToken.None);
        await Task.Delay(500); // quiet period (500 ms) before a negative assertion: the cancelled job must never start
        await worker.StopAsync(CancellationToken.None);

        sqlCalls.ShouldBe(0, "a cancelled job must never start");
        (await b.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldBe(AsyncJobState.Cancelled);
        (await a.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldBe(AsyncJobState.Cancelled);
        (await b.GetJobResultStreamAsync(job.JobId, _tenant, "alice")).ShouldBeNull();
    }

    private sealed class StaleOnceState(IDistributedClusterStateProvider inner, AsyncJobClusterRecord stale) : IDistributedClusterStateProvider
    {
        private int _served;

        public ValueTask<T?> GetAsync<T>(string key, CancellationToken ct = default)
        {
            if (typeof(T) == typeof(AsyncJobClusterRecord) && Interlocked.Exchange(ref _served, 1) == 0)
            {
                return ValueTask.FromResult((T?)(object)stale);
            }

            return inner.GetAsync<T>(key, ct);
        }

        public ValueTask SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) => inner.SetAsync(key, value, ttl, ct);
        public ValueTask<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) => inner.SetIfNotExistsAsync(key, value, ttl, ct);
        public ValueTask<bool> RemoveAsync(string key, CancellationToken ct = default) => inner.RemoveAsync(key, ct);
        public ValueTask<long?> IncrementAsync(string key, long delta, TimeSpan ttl, CancellationToken ct = default) => inner.IncrementAsync(key, delta, ttl, ct);
        public ValueTask<(BudgetConsumeOutcome Outcome, long ConsumedAfter)> TryConsumeBudgetAsync(string key, long cost, long limit, TimeSpan ttl, CancellationToken ct = default) => inner.TryConsumeBudgetAsync(key, cost, limit, ttl, ct);
        public ValueTask PublishEventAsync<T>(string channel, T payload, CancellationToken ct = default) => inner.PublishEventAsync(channel, payload, ct);
        public IAsyncDisposable SubscribeAsync<T>(string channel, Func<T, ValueTask> handler, CancellationToken ct = default) => inner.SubscribeAsync(channel, handler, ct);
        public ValueTask<IAsyncDisposable?> TryAcquireLockAsync(string resourceKey, TimeSpan expiry, CancellationToken ct = default) => inner.TryAcquireLockAsync(resourceKey, expiry, ct);
        public ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default) => inner.TryAcquireLeaseAsync(resourceKey, ttl, ct);
        public ValueTask<bool?> TryAcquireSlotAsync(string setKey, string member, int limit, TimeSpan ttl, CancellationToken ct = default) => inner.TryAcquireSlotAsync(setKey, member, limit, ttl, ct);
        public ValueTask<bool> RenewSlotAsync(string setKey, string member, TimeSpan ttl, CancellationToken ct = default) => inner.RenewSlotAsync(setKey, member, ttl, ct);
        public ValueTask ReleaseSlotAsync(string setKey, string member, CancellationToken ct = default) => inner.ReleaseSlotAsync(setKey, member, ct);
    }

    [Fact]
    public async Task RemoteCancelRacingCompletion_DoesNotOverwriteCompletedRecord()
    {
        var a = Node(_auditA, "a");
        var job = await SubmitAsync(a);
        var queuedRecord = (await _state.GetAsync<AsyncJobClusterRecord>($"asyncjob:t:{job.JobId}"))!;
        var b = Node(_auditB, "b", new StaleOnceState(_state, queuedRecord));
        var file = Path.Combine(a.ScratchDirectory, "t", $"{job.JobId}.json");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "[]");
        await a.TryTransitionAsync(job with { State = AsyncJobState.Completed, CompletedAt = _time.GetUtcNow(), ResultFilePath = file }, CancellationToken.None);

        // B decided on a stale Queued read; the job completed in between.
        (await b.CancelJobAsync(job.JobId, _tenant, "alice")).ShouldBeFalse();

        (await _state.GetAsync<AsyncJobClusterRecord>($"asyncjob:t:{job.JobId}"))!.State.ShouldBe(AsyncJobState.Completed);
        (await b.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldBe(AsyncJobState.Completed);
    }

    [Fact]
    public async Task Worker_SubscribeFailure_DoesNotStopProcessing()
    {
        var state = new DelegatingClusterStateProvider(_state) { OnSubscribe = _ => throw new ClusterStateUnavailableException() };
        var node = Node(_auditA, "a", state);
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sql = new StubGovernedSqlExecutionService
        {
            OnBuffered = (_, _, _, _) => { done.TrySetResult(); return Task.FromResult(AsyncJobWorkerConcurrencyTests.EmptyResult()); }
        };
        var worker = new AsyncQueryJobBackgroundWorker(
            node, node, AsyncJobWorkerConcurrencyTests.Scopes(sql), new InMemoryAuditLogRepository(),
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance,
            clusterState: state, topology: new ClusterStateTopology(ClusterStateMode.External));
        await SubmitAsync(node);

        await worker.StartAsync(CancellationToken.None);
        await done.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await worker.StopAsync(CancellationToken.None);
    }

    // ---- re-review minors ----

    [Fact]
    public async Task CancelSignal_TombstoneRequesterMismatch_IsIgnored()
    {
        var a = Node(_auditA, "a");
        var job = await SubmitAsync(a);
        await a.TryTransitionAsync(job with { State = AsyncJobState.Running, StartedAt = _time.GetUtcNow() }, CancellationToken.None);
        await _state.SetAsync($"asyncjob:t:{job.JobId}:cancel", new AsyncJobCancelTombstone("t", job.JobId, "bob", _time.GetUtcNow()), TimeSpan.FromHours(1));

        await a.ApplyCancelSignalAsync(new AsyncJobCancelSignal("t", job.JobId, "alice"), CancellationToken.None);

        (await a.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldNotBe(AsyncJobState.Cancelled);
    }

    [Fact]
    public async Task CancelSignal_WhileStateUnavailable_IsIgnored()
    {
        var state = new DelegatingClusterStateProvider(_state)
        {
            OnGet = _ => throw new ClusterStateUnavailableException()
        };
        var a = Node(_auditA, "a", state);
        var job = await SubmitAsync(a);

        await a.ApplyCancelSignalAsync(new AsyncJobCancelSignal("t", job.JobId, "alice"), CancellationToken.None);

        (await a.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldBe(AsyncJobState.Queued);
    }

    [Fact]
    public async Task CancelOnNodeB_DuringRunning_EndsCancelledAndDeletesFile()
    {
        var a = Node(_auditA, "a");
        var b = Node(_auditB, "b");
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sql = new StubGovernedSqlExecutionService
        {
            OnBuffered = async (_, _, _, _) => { running.TrySetResult(); await release.Task; return AsyncJobWorkerConcurrencyTests.EmptyResult(); }
        };
        var worker = new AsyncQueryJobBackgroundWorker(
            a, a, AsyncJobWorkerConcurrencyTests.Scopes(sql), new InMemoryAuditLogRepository(),
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance,
            clusterState: _state, topology: new ClusterStateTopology(ClusterStateMode.External));
        await worker.StartAsync(CancellationToken.None);
        var job = await SubmitAsync(a);
        await running.Task.WaitAsync(TimeSpan.FromSeconds(10));

        (await b.CancelJobAsync(job.JobId, _tenant, "alice")).ShouldBeTrue();
        release.SetResult(); // the driver ignores the token and finishes anyway
        await Task.Delay(500); // quiet period (500 ms): lets the token-ignoring driver finish before the cancelled-state assertions
        await worker.StopAsync(CancellationToken.None);

        (await b.GetJobAsync(job.JobId, _tenant, "alice"))!.State.ShouldBe(AsyncJobState.Cancelled);
        Directory.Exists(a.ScratchDirectory).ShouldBeTrue();
        Directory.GetFiles(a.ScratchDirectory, "*", SearchOption.AllDirectories).ShouldBeEmpty();
    }

    [Fact]
    public async Task CompletedTransition_RetriesTombstoneRead_BeforeFailingOpen()
    {
        var tombstone = new AsyncJobCancelTombstone("t", "x", "alice", _time.GetUtcNow());
        var reads = 0;
        var state = new DelegatingClusterStateProvider(_state)
        {
            OnGet = _ => ++reads == 1 ? throw new ClusterStateUnavailableException() : tombstone
        };
        var a = Node(_auditA, "a", state);
        var job = await SubmitAsync(a);

        var accepted = await a.TryTransitionAsync(job with { State = AsyncJobState.Completed, CompletedAt = _time.GetUtcNow() }, CancellationToken.None);

        accepted.ShouldBeFalse("the second read sees the tombstone");
    }

    private sealed class DelegatingClusterStateProvider(IDistributedClusterStateProvider inner) : IDistributedClusterStateProvider
    {
        public Func<string, object?>? OnGet { get; init; }
        public Action<string>? OnSet { get; init; }
        public Action<string>? OnSubscribe { get; init; }

        public ValueTask<T?> GetAsync<T>(string key, CancellationToken ct = default)
            => OnGet is not null ? ValueTask.FromResult((T?)OnGet(key)) : inner.GetAsync<T>(key, ct);
        public ValueTask SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
        {
            OnSet?.Invoke(key);
            return inner.SetAsync(key, value, ttl, ct);
        }
        public ValueTask<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) => inner.SetIfNotExistsAsync(key, value, ttl, ct);
        public ValueTask<bool> RemoveAsync(string key, CancellationToken ct = default) => inner.RemoveAsync(key, ct);
        public ValueTask<long?> IncrementAsync(string key, long delta, TimeSpan ttl, CancellationToken ct = default) => inner.IncrementAsync(key, delta, ttl, ct);
        public ValueTask<(BudgetConsumeOutcome Outcome, long ConsumedAfter)> TryConsumeBudgetAsync(string key, long cost, long limit, TimeSpan ttl, CancellationToken ct = default)
            => inner.TryConsumeBudgetAsync(key, cost, limit, ttl, ct);
        public ValueTask PublishEventAsync<T>(string channel, T payload, CancellationToken ct = default) => inner.PublishEventAsync(channel, payload, ct);
        public IAsyncDisposable SubscribeAsync<T>(string channel, Func<T, ValueTask> handler, CancellationToken ct = default)
        {
            OnSubscribe?.Invoke(channel);
            return inner.SubscribeAsync(channel, handler, ct);
        }
        public ValueTask<IAsyncDisposable?> TryAcquireLockAsync(string resourceKey, TimeSpan expiry, CancellationToken ct = default) => inner.TryAcquireLockAsync(resourceKey, expiry, ct);
        public ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default) => inner.TryAcquireLeaseAsync(resourceKey, ttl, ct);
        public ValueTask<bool?> TryAcquireSlotAsync(string setKey, string member, int limit, TimeSpan ttl, CancellationToken ct = default) => inner.TryAcquireSlotAsync(setKey, member, limit, ttl, ct);
        public ValueTask<bool> RenewSlotAsync(string setKey, string member, TimeSpan ttl, CancellationToken ct = default) => inner.RenewSlotAsync(setKey, member, ttl, ct);
        public ValueTask ReleaseSlotAsync(string setKey, string member, CancellationToken ct = default) => inner.ReleaseSlotAsync(setKey, member, ct);
    }
}
