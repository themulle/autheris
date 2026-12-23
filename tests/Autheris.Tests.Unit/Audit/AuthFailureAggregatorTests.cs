using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Audit;

public sealed class AuthFailureAggregatorTests
{
    private readonly IAuditLogRepository _auditRepo = Substitute.For<IAuditLogRepository>();
    private readonly List<AuditLogEntry> _recorded = [];

    public AuthFailureAggregatorTests()
    {
        _auditRepo.RecordAuditEventAsync(Arg.Do<AuditLogEntry>(e => { lock (_recorded) { _recorded.Add(e); } }), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);
    }

    [Fact]
    public async Task RecordFailureAsync_FirstFailureInWindow_RecordsImmediately()
    {
        var options = Microsoft.Extensions.Options.Options.Create(new GatewayOptions());
        var aggregator = new AuthFailureAggregator(_auditRepo, options, NullLogger<AuthFailureAggregator>.Instance);

        await aggregator.RecordFailureAsync("192.168.1.50", "INVALID_CREDENTIALS", "user1");

        _recorded.Count.ShouldBe(1);
        _recorded[0].EventType.ShouldBe(AuditEventTypes.AuthFailed);
        _recorded[0].Decision.ShouldBe("DENY");
        _recorded[0].DetailsJson.ShouldContain("192.168.1.50");
    }

    [Fact]
    public async Task RecordFailureAsync_MultipleFailuresInSameWindow_AggregatesAndDoesNotSpam()
    {
        var options = Microsoft.Extensions.Options.Options.Create(new GatewayOptions());
        var aggregator = new AuthFailureAggregator(_auditRepo, options, NullLogger<AuthFailureAggregator>.Instance);

        // 100 failures in rapid succession
        for (int i = 0; i < 100; i++)
        {
            await aggregator.RecordFailureAsync("192.168.1.50", "INVALID_CREDENTIALS", "user1");
        }

        // First one was recorded immediately, subsequent ones buffered
        _recorded.Count.ShouldBeLessThan(10);

        // Flush window
        await aggregator.FlushAsync();

        // Check aggregated event or count
        _recorded.ShouldContain(e => e.DetailsJson.Contains("\"count\":") || e.EventType == AuditEventTypes.AuthBruteForceDetected);
    }

    [Fact]
    public async Task RecordFailureAsync_ExcessiveFailures_EmitsBruteForceDetectedOncePerWindow()
    {
        var options = Microsoft.Extensions.Options.Options.Create(new GatewayOptions());
        var aggregator = new AuthFailureAggregator(_auditRepo, options, NullLogger<AuthFailureAggregator>.Instance, bruteForceThreshold: 10);

        for (int i = 0; i < 25; i++)
        {
            await aggregator.RecordFailureAsync("10.0.0.99", "BAD_PASSWORD", "admin");
        }

        await aggregator.FlushAsync();

        var bruteForceEvents = _recorded.FindAll(e => e.EventType == AuditEventTypes.AuthBruteForceDetected);
        bruteForceEvents.Count.ShouldBe(1);
        bruteForceEvents[0].DetailsJson.ShouldContain("10.0.0.99");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FlushAsync_WhenTheAuditWriteFails_KeepsTheCountedFailuresForTheNextFlush()
    {
        var aggregator = CreateAggregator(threshold: int.MaxValue);
        for (var i = 0; i < 5; i++)
        {
            await aggregator.RecordFailureAsync("10.0.0.7", "BAD_PASSWORD", "admin");
        }

        _recorded.Count.ShouldBe(1);
        _auditRepo.RecordAuditEventAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new InvalidOperationException("store unavailable")));
        await aggregator.FlushAsync();
        _recorded.Count.ShouldBe(1);

        _auditRepo.RecordAuditEventAsync(Arg.Do<AuditLogEntry>(e => { lock (_recorded) { _recorded.Add(e); } }), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);
        await aggregator.FlushAsync();

        _recorded.Count.ShouldBe(2);
        _recorded[1].DetailsJson.ShouldContain("\"totalFailuresInWindow\":5");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FlushAsync_WhenTheAuditWriteFails_KeepsTheSuppressedDenialsForTheNextFlush()
    {
        var aggregator = CreateAggregator(time: new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 14, 10, 0, TimeSpan.Zero)));
        for (var i = 0; i < 4; i++)
        {
            await aggregator.RecordForbiddenAsync(ForbiddenEntry(), "/api/v1/admin");
        }

        _auditRepo.RecordAuditEventAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new InvalidOperationException("store unavailable")));
        await aggregator.FlushAsync();

        _auditRepo.RecordAuditEventAsync(Arg.Do<AuditLogEntry>(e => { lock (_recorded) { _recorded.Add(e); } }), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);
        await aggregator.FlushAsync();

        _recorded.ShouldContain(e => e.DetailsJson.Contains("\"totalDenialsInWindow\":4"));
    }

    private const int Contenders = 64;

    private AuthFailureAggregator CreateAggregator(int threshold = 20, TimeProvider? time = null) =>
        new(_auditRepo, Microsoft.Extensions.Options.Options.Create(new GatewayOptions()), NullLogger<AuthFailureAggregator>.Instance, threshold, time);

    private static async Task RunConcurrentlyAsync(Func<Task> action)
    {
        using var gate = new ManualResetEventSlim(false);
        var tasks = new Task[Contenders];
        for (var i = 0; i < tasks.Length; i++)
        {
            tasks[i] = Task.Run(async () =>
            {
                gate.Wait();
                await action();
            });
        }

        gate.Set();
        await Task.WhenAll(tasks);
    }

    private static AuditLogEntry ForbiddenEntry() => new()
    {
        EventType = AuditEventTypes.AuthzEndpointDenied,
        ActorSid = new Sid("S-1-5-21-A"),
        TargetTable = "/api/v1/admin",
        Decision = "DENY",
        TraceId = "trace-1",
        DetailsJson = "{}"
    };

    [Fact]
    [Trait("Category", "Security")]
    public async Task RecordForbiddenAsync_ConcurrentSameKey_WritesOneImmediateRecord_AndFlushReportsTotalN()
    {
        var aggregator = CreateAggregator(time: new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 14, 10, 0, TimeSpan.Zero)));

        await RunConcurrentlyAsync(() => aggregator.RecordForbiddenAsync(ForbiddenEntry(), "/api/v1/admin"));

        _recorded.Count.ShouldBe(1);

        await aggregator.FlushAsync();

        _recorded.Count.ShouldBe(2);
        _recorded[1].DetailsJson.ShouldContain($"\"totalDenialsInWindow\":{Contenders}");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RecordFailureAsync_ConcurrentSameKey_WritesOneImmediateRecord()
    {
        var aggregator = CreateAggregator(threshold: int.MaxValue);

        await RunConcurrentlyAsync(() => aggregator.RecordFailureAsync("10.0.0.5", "BAD_PASSWORD", "admin"));

        _recorded.Count.ShouldBe(1);
        _recorded[0].EventType.ShouldBe(AuditEventTypes.AuthFailed);

        await aggregator.FlushAsync();

        _recorded.Count.ShouldBe(2);
        _recorded[1].DetailsJson.ShouldContain($"\"totalFailuresInWindow\":{Contenders}");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RecordRateLimitAsync_ConcurrentSameKey_WritesOneImmediateRecord()
    {
        var aggregator = CreateAggregator();

        await RunConcurrentlyAsync(() => aggregator.RecordRateLimitAsync("10.0.0.6", "S-1-5-21-A"));

        _recorded.Count.ShouldBe(1);
        _recorded[0].EventType.ShouldBe(AuditEventTypes.RateLimitExceeded);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RecordFailureAsync_ConcurrentBeyondThreshold_EmitsBruteForceOnce()
    {
        var aggregator = CreateAggregator(threshold: 5);

        await RunConcurrentlyAsync(() => aggregator.RecordFailureAsync("10.0.0.7", "BAD_PASSWORD", "admin"));

        _recorded.FindAll(e => e.EventType == AuditEventTypes.AuthBruteForceDetected).Count.ShouldBe(1);
        _recorded.FindAll(e => e.EventType == AuditEventTypes.AuthFailed).Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FlushAsync_RecordAfterFlush_StartsNewWindowWithImmediateRecord()
    {
        var aggregator = CreateAggregator(threshold: int.MaxValue);

        await aggregator.RecordFailureAsync("10.0.0.8", "BAD_PASSWORD", "admin");
        await aggregator.RecordFailureAsync("10.0.0.8", "BAD_PASSWORD", "admin");
        await aggregator.FlushAsync();
        var beforeNewWindow = _recorded.Count;

        await aggregator.RecordFailureAsync("10.0.0.8", "BAD_PASSWORD", "admin");

        _recorded.Count.ShouldBe(beforeNewWindow + 1);
        _recorded[^1].DetailsJson.ShouldContain("\"count\":1");

        await aggregator.FlushAsync();

        _recorded.Count.ShouldBe(beforeNewWindow + 1);
    }

    [Fact]
    public async Task FlushAsync_FailureRecordedDuringInFlightFlush_IsNotLostAndAppearsInNextFlush()
    {
        var flushStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFlush = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var localRecorded = new List<AuditLogEntry>();
        int firstAggregateSeen = 0;

        var repo = new CallbackAuditRepository(async (entry, _) =>
        {
            lock (localRecorded)
            {
                localRecorded.Add(entry);
            }

            if (entry.TargetTable == "auth/aggregate" && Interlocked.Exchange(ref firstAggregateSeen, 1) == 0)
            {
                flushStarted.TrySetResult();
                await releaseFlush.Task;
            }
        });

        var aggregator = new AuthFailureAggregator(
            repo,
            Microsoft.Extensions.Options.Options.Create(new GatewayOptions()),
            NullLogger<AuthFailureAggregator>.Instance,
            bruteForceThreshold: int.MaxValue);

        await aggregator.RecordFailureAsync("10.0.1.1", "BAD_PASSWORD", "user1");
        await aggregator.RecordFailureAsync("10.0.1.1", "BAD_PASSWORD", "user1");

        var flushTask = aggregator.FlushAsync();
        await flushStarted.Task;

        // Record new failures while the first FlushAsync is awaiting DB I/O.
        await aggregator.RecordFailureAsync("10.0.1.1", "BAD_PASSWORD", "user1");
        await aggregator.RecordFailureAsync("10.0.1.1", "BAD_PASSWORD", "user1");

        releaseFlush.SetResult();
        await flushTask;

        await aggregator.FlushAsync();

        List<AuditLogEntry> snapshot;
        lock (localRecorded)
        {
            snapshot = [.. localRecorded];
        }

        snapshot.FindAll(e => e.TargetTable == "auth/aggregate").Count.ShouldBe(2);
        snapshot.FindAll(e => e.TargetTable == "auth/session").Count.ShouldBe(2);
    }

    [Fact]
    public async Task RecordFailureAsync_DistinctKeysBeyondMaxBuckets_RouteToOverflowBucket()
    {
        var localRecorded = new List<AuditLogEntry>();
        var repo = new CallbackAuditRepository((entry, _) =>
        {
            lock (localRecorded)
            {
                localRecorded.Add(entry);
            }
            return Task.CompletedTask;
        });

        var aggregator = new AuthFailureAggregator(
            repo,
            Microsoft.Extensions.Options.Options.Create(new GatewayOptions()),
            NullLogger<AuthFailureAggregator>.Instance,
            bruteForceThreshold: int.MaxValue);

        const int totalDistinctKeys = 5200;
        for (int i = 0; i < totalDistinctKeys; i++)
        {
            await aggregator.RecordFailureAsync($"invalid-host-{i}", "BAD_PASSWORD", "user");
        }

        await aggregator.FlushAsync();

        List<AuditLogEntry> snapshot;
        lock (localRecorded)
        {
            snapshot = [.. localRecorded];
        }

        // First 5000 unique keys + 1 overflow bucket = 5001 immediate auth/session events,
        // and the overflow bucket aggregates the remaining 199 failures on flush.
        snapshot.FindAll(e => e.TargetTable == "auth/session").Count.ShouldBe(5001);
        var overflowAggregate = snapshot.FindAll(e => e.TargetTable == "auth/aggregate" && e.DetailsJson.Contains("__overflow__"));
        overflowAggregate.Count.ShouldBe(1);
        overflowAggregate[0].DetailsJson.ShouldContain("\"totalFailuresInWindow\":200");
    }

    private sealed class CallbackAuditRepository : IAuditLogRepository
    {
        private readonly Func<AuditLogEntry, CancellationToken, Task> _onRecord;

        public CallbackAuditRepository(Func<AuditLogEntry, CancellationToken, Task> onRecord)
        {
            _onRecord = onRecord;
        }

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default) => _onRecord(entry, ct);

        public Task RecordAuditEventAsync(AuditLogEntry entry, System.Data.Common.DbTransaction existingTx, CancellationToken ct = default) =>
            _onRecord(entry, ct);

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>([]);

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null,
            Sid? actorSid = null,
            DateTimeOffset? since = null,
            int limit = 1000,
            CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>([]);

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default) =>
            Task.FromResult(true);

        public Task<Autheris.Application.Governance.Paging.AuditLogPage> QueryAuditLogPageAsync(
            Autheris.Application.Governance.Paging.AuditLogPageQuery query,
            CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
