namespace Autheris.Tests.Unit.Security;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.State;
using Autheris.Infrastructure.Health;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Review E-14 (cluster state atomic increment), R3-4 (cached anonymous health probe).</summary>
[Trait("Category", "Security")]
public sealed class MediumsGroupBTests
{
    // ---------------------------------------------------------------- E-14

    [Fact]
    public async Task E14_InMemoryIncrementIsAtomic()
    {
        var shared = new InMemoryClusterStateProvider();
        await Task.WhenAll(Enumerable.Range(0, 200).Select(_ => shared.IncrementAsync("k", 1, TimeSpan.FromMinutes(1)).AsTask()));
        (await shared.GetAsync<long>("k")).ShouldBe(200);
    }

    // ---------------------------------------------------------------- R3-4

    [Fact]
    public async Task R34_ConcurrentAnonymousHealthRequestsShareOneProbe()
    {
        var inner = Substitute.For<IGatewayHealthCheckService>();
        var gate = new TaskCompletionSource<GatewayHealthReport>();
        var calls = 0;
        inner.CheckHealthAsync(Arg.Any<CancellationToken>()).Returns(_ =>
        {
            Interlocked.Increment(ref calls);
            return gate.Task;
        });
        var cached = new CachedGatewayHealthCheckService(inner, TimeSpan.FromMinutes(1));

        var requests = Enumerable.Range(0, 50).Select(_ => cached.CheckHealthAsync()).ToArray();
        gate.SetResult(new GatewayHealthReport(true, []));
        await Task.WhenAll(requests);
        await cached.CheckHealthAsync();

        calls.ShouldBe(1);
    }

    [Fact]
    public async Task R34_ReportIsProbedAgainAfterTtl()
    {
        var inner = Substitute.For<IGatewayHealthCheckService>();
        inner.CheckHealthAsync(Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GatewayHealthReport(true, [])));
        var time = new ManualTime();
        var cached = new CachedGatewayHealthCheckService(inner, TimeSpan.FromSeconds(5), time);

        await cached.CheckHealthAsync();
        await cached.CheckHealthAsync();
        await inner.Received(1).CheckHealthAsync(Arg.Any<CancellationToken>());

        time.Advance(TimeSpan.FromSeconds(6));
        await cached.CheckHealthAsync();
        await inner.Received(2).CheckHealthAsync(Arg.Any<CancellationToken>());
    }

    private sealed class ManualTime : TimeProvider
    {
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        public void Advance(TimeSpan by) => _ticks += by.Ticks;
    }
}
