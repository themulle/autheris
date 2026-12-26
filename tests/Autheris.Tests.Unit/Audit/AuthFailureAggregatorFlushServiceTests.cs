using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Audit;

public sealed class AuthFailureAggregatorFlushServiceTests
{

    [Fact]
    [Trait("Category", "Security")]
    public async Task Service_FlushesEveryInterval_AndOnceOnShutdown()
    {
        var aggregator = new CountingAggregator();
        var time = new FakeTimeProvider();
        var service = new AuthFailureAggregatorFlushService(aggregator, NullLogger<AuthFailureAggregatorFlushService>.Instance, time);

        await service.StartAsync(CancellationToken.None);
        await AdvanceUntilAsync(time, () => Volatile.Read(ref aggregator.Flushes) >= 1);
        await AdvanceUntilAsync(time, () => Volatile.Read(ref aggregator.Flushes) >= 2);

        await service.StopAsync(CancellationToken.None);

        aggregator.Flushes.ShouldBeGreaterThanOrEqualTo(3);
    }

    /// <summary>Advances the fake clock by one interval per round until the condition holds: a tick that arrives before the service waits for it is kept, so advancing again never loses an interval.</summary>
    private static async Task AdvanceUntilAsync(FakeTimeProvider time, Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(60);
        while (!condition() && DateTime.UtcNow < deadline)
        {
            time.Advance(AuthFailureAggregatorFlushService.FlushInterval);
            for (var i = 0; i < 100 && !condition(); i++)
            {
                await Task.Yield();
            }
        }

        condition().ShouldBeTrue();
    }

    private sealed class CountingAggregator : IAuthFailureAggregator
    {
        public int Flushes;

        public Task RecordFailureAsync(string sourceIp, string reasonCode, string? principal = null, CancellationToken ct = default) => Task.CompletedTask;

        public Task RecordRateLimitAsync(string sourceIp, string? sid = null, CancellationToken ct = default) => Task.CompletedTask;

        public Task RecordForbiddenAsync(AuditLogEntry entry, string path, int statusCode, string? sourceIp, CancellationToken ct = default) => Task.CompletedTask;

        public Task FlushAsync(CancellationToken ct = default)
        {
            Interlocked.Increment(ref Flushes);
            return Task.CompletedTask;
        }
    }
}
