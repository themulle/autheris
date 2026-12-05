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

        await aggregator.RecordFailureAsync("192.168.1.50", "INVALID_CREDENTIALS", "user1", "tenant1");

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
            await aggregator.RecordFailureAsync("192.168.1.50", "INVALID_CREDENTIALS", "user1", "tenant1");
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
            await aggregator.RecordFailureAsync("10.0.0.99", "BAD_PASSWORD", "admin", "tenant1");
        }

        await aggregator.FlushAsync();

        var bruteForceEvents = _recorded.FindAll(e => e.EventType == AuditEventTypes.AuthBruteForceDetected);
        bruteForceEvents.Count.ShouldBe(1);
        bruteForceEvents[0].DetailsJson.ShouldContain("10.0.0.99");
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
        TenantId = new TenantId("tenant-alpha"),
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

        await RunConcurrentlyAsync(() => aggregator.RecordFailureAsync("10.0.0.5", "BAD_PASSWORD", "admin", "tenant1"));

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

        await RunConcurrentlyAsync(() => aggregator.RecordRateLimitAsync("10.0.0.6", "S-1-5-21-A", "tenant1"));

        _recorded.Count.ShouldBe(1);
        _recorded[0].EventType.ShouldBe(AuditEventTypes.RateLimitExceeded);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RecordFailureAsync_ConcurrentBeyondThreshold_EmitsBruteForceOnce()
    {
        var aggregator = CreateAggregator(threshold: 5);

        await RunConcurrentlyAsync(() => aggregator.RecordFailureAsync("10.0.0.7", "BAD_PASSWORD", "admin", "tenant1"));

        _recorded.FindAll(e => e.EventType == AuditEventTypes.AuthBruteForceDetected).Count.ShouldBe(1);
        _recorded.FindAll(e => e.EventType == AuditEventTypes.AuthFailed).Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FlushAsync_RecordAfterFlush_StartsNewWindowWithImmediateRecord()
    {
        var aggregator = CreateAggregator(threshold: int.MaxValue);

        await aggregator.RecordFailureAsync("10.0.0.8", "BAD_PASSWORD", "admin", "tenant1");
        await aggregator.RecordFailureAsync("10.0.0.8", "BAD_PASSWORD", "admin", "tenant1");
        await aggregator.FlushAsync();
        var beforeNewWindow = _recorded.Count;

        await aggregator.RecordFailureAsync("10.0.0.8", "BAD_PASSWORD", "admin", "tenant1");

        _recorded.Count.ShouldBe(beforeNewWindow + 1);
        _recorded[^1].DetailsJson.ShouldContain("\"count\":1");

        await aggregator.FlushAsync();

        _recorded.Count.ShouldBe(beforeNewWindow + 1);
    }
}
