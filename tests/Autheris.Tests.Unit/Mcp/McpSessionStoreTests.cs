namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.State;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class McpSessionStoreTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void Touch_WhenSessionRemovedConcurrently_DoesNotResurrectSession()
    {
        var store = new McpSessionStore(NullLogger<McpSessionStore>.Instance);
        var session = store.CreateSession("sp-agent", "tenant-alpha", "S-1-5-21-1001");

        var touched = store.Touch(session.SessionId, () => store.RemoveSession(session.SessionId));

        touched.ShouldBeNull();
        store.GetSession(session.SessionId).ShouldBeNull();
        store.Count.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Touch_InFlightClusterPersistOverlappingRemoveSession_DoesNotResurrectInClusterState()
    {
        var clusterState = new RecordingClusterState();
        var store = new McpSessionStore(NullLogger<McpSessionStore>.Instance, clusterState);

        var createCompleted = clusterState.ExpectNextSetCompleted();
        var session = store.CreateSession("sp-agent", "tenant-alpha", "S-1-5-21-1001");
        await createCompleted.Task.WaitAsync(WaitHelper.HangGuard);

        var touchSetEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowTouchSetToComplete = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        clusterState.PauseNextSet(touchSetEntered, allowTouchSetToComplete);

        // Touch triggers a background SetAsync that remains in-flight when RemoveSession is invoked.
        store.GetSession(session.SessionId).ShouldNotBeNull();
        await touchSetEntered.Task.WaitAsync(WaitHelper.HangGuard);

        var removeCompleted = clusterState.ExpectNextRemoveCompleted();
        store.RemoveSession(session.SessionId).ShouldBeTrue();

        // Allow the delayed SetAsync from Touch to complete; serialized per-session remote ops must
        // execute RemoveAsync after the in-flight SetAsync rather than letting Touch resurrect it.
        allowTouchSetToComplete.TrySetResult();
        await removeCompleted.Task.WaitAsync(WaitHelper.HangGuard);

        clusterState.TryGetSession(session.SessionId).ShouldBeNull();
        clusterState.RemoveCalls.ShouldBe(1);
        store.GetSession(session.SessionId).ShouldBeNull();
        (await store.GetSessionAsync(session.SessionId)).ShouldBeNull();
        store.Count.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Touch_DelayedPersistAfterRemoveSession_DoesNotWriteToClusterState()
    {
        var clusterState = new RecordingClusterState();
        var store = new McpSessionStore(NullLogger<McpSessionStore>.Instance, clusterState);

        var createCompleted = clusterState.ExpectNextSetCompleted();
        var session = store.CreateSession("sp-agent", "tenant-alpha", "S-1-5-21-1001");
        await createCompleted.Task.WaitAsync(WaitHelper.HangGuard);

        var removeCompleted = clusterState.ExpectNextRemoveCompleted();
        store.Touch(session.SessionId, beforePersist: () =>
        {
            store.RemoveSession(session.SessionId).ShouldBeTrue();
        }).ShouldNotBeNull();

        await removeCompleted.Task.WaitAsync(WaitHelper.HangGuard);

        clusterState.SetCalls.ShouldBe(1);
        clusterState.RemoveCalls.ShouldBe(1);
        clusterState.TryGetSession(session.SessionId).ShouldBeNull();
        store.GetSession(session.SessionId).ShouldBeNull();
    }

    private sealed class RecordingClusterState : IDistributedClusterStateProvider
    {
        private readonly ConcurrentDictionary<string, McpSessionContext> _entries = new(StringComparer.Ordinal);
        private TaskCompletionSource? _nextSetCompleted;
        private TaskCompletionSource? _nextRemoveCompleted;
        private TaskCompletionSource? _pauseSetEntered;
        private TaskCompletionSource? _pauseSetGate;
        private int _setCalls;
        private int _removeCalls;

        public int SetCalls => Volatile.Read(ref _setCalls);
        public int RemoveCalls => Volatile.Read(ref _removeCalls);

        public McpSessionContext? TryGetSession(string sessionId) =>
            _entries.TryGetValue($"mcp:session:{sessionId}", out var value) ? value : null;

        public TaskCompletionSource ExpectNextSetCompleted()
        {
            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Volatile.Write(ref _nextSetCompleted, tcs);
            return tcs;
        }

        public TaskCompletionSource ExpectNextRemoveCompleted()
        {
            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Volatile.Write(ref _nextRemoveCompleted, tcs);
            return tcs;
        }

        public void PauseNextSet(TaskCompletionSource entered, TaskCompletionSource gate)
        {
            Volatile.Write(ref _pauseSetEntered, entered);
            Volatile.Write(ref _pauseSetGate, gate);
        }

        public ValueTask<T?> GetAsync<T>(string key, CancellationToken ct = default) =>
            new(_entries.TryGetValue(key, out var val) && val is T typed ? typed : default);

        public async ValueTask SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _setCalls);
            var entered = Interlocked.Exchange(ref _pauseSetEntered, null);
            var gate = Interlocked.Exchange(ref _pauseSetGate, null);
            if (entered != null && gate != null)
            {
                entered.TrySetResult();
                await gate.Task.ConfigureAwait(false);
            }

            if (value is McpSessionContext session)
            {
                _entries[key] = session;
            }

            Interlocked.Exchange(ref _nextSetCompleted, null)?.TrySetResult();
        }

        public ValueTask<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) =>
            value is McpSessionContext session ? new(_entries.TryAdd(key, session)) : new(false);

        public ValueTask<bool> RemoveAsync(string key, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _removeCalls);
            var removed = _entries.TryRemove(key, out _);
            Interlocked.Exchange(ref _nextRemoveCompleted, null)?.TrySetResult();
            return new ValueTask<bool>(removed);
        }

        public ValueTask<long?> IncrementAsync(string key, long delta, TimeSpan ttl, CancellationToken ct = default) => new((long?)null);
        public ValueTask<(BudgetConsumeOutcome Outcome, long ConsumedAfter)> TryConsumeBudgetAsync(string key, long cost, long limit, TimeSpan ttl, CancellationToken ct = default) => new((BudgetConsumeOutcome.StoreUnavailable, 0L));
        public ValueTask PublishEventAsync<T>(string channel, T payload, CancellationToken ct = default) => ValueTask.CompletedTask;
        public IAsyncDisposable SubscribeAsync<T>(string channel, Func<T, ValueTask> handler, CancellationToken ct = default) => new NoOpDisposable();
        public ValueTask<IAsyncDisposable?> TryAcquireLockAsync(string resourceKey, TimeSpan expiry, CancellationToken ct = default) => new((IAsyncDisposable?)null);
        public ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default) => new((IDistributedLease?)null);
        public ValueTask<bool?> TryAcquireSlotAsync(string setKey, string member, int limit, TimeSpan ttl, CancellationToken ct = default) => new((bool?)null);
        public ValueTask<bool> RenewSlotAsync(string setKey, string member, TimeSpan ttl, CancellationToken ct = default) => new(false);
        public ValueTask ReleaseSlotAsync(string setKey, string member, CancellationToken ct = default) => ValueTask.CompletedTask;

        private sealed class NoOpDisposable : IAsyncDisposable
        {
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
