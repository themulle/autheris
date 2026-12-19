using Autheris.Application.Runtime.Budgets;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Performance;

public sealed class GlobalInFlightByteBudgetTests
{
    [Fact]
    public void DefaultMaxBytes_Is512MiB()
    {
        var budget = new GlobalInFlightByteBudget();
        budget.MaxBytes.ShouldBe(512L * 1024 * 1024);
        budget.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public void TryReserve_AndDispose_TracksBytesAccurately()
    {
        var budget = new GlobalInFlightByteBudget(1024);

        budget.TryReserve(400, out var lease1).ShouldBeTrue();
        budget.CurrentBytes.ShouldBe(400);

        budget.TryReserve(600, out var lease2).ShouldBeTrue();
        budget.CurrentBytes.ShouldBe(1000);

        lease1.Dispose();
        budget.CurrentBytes.ShouldBe(600);

        lease2.Dispose();
        budget.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public void TryReserve_ExceedingCap_ReturnsFalseWithoutMutatingCurrent()
    {
        var budget = new GlobalInFlightByteBudget(100);

        budget.TryReserve(70, out var lease).ShouldBeTrue();
        using (lease)
        {
            budget.TryReserve(31, out var rejected).ShouldBeFalse();
            rejected.ReservedBytes.ShouldBe(0);
            budget.CurrentBytes.ShouldBe(70);
        }

        budget.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public void Dispose_CalledMultipleTimes_ReleasesOnlyOnce()
    {
        var budget = new GlobalInFlightByteBudget(100);

        budget.TryReserve(60, out var lease1).ShouldBeTrue();
        budget.TryReserve(30, out var lease2).ShouldBeTrue();
        budget.CurrentBytes.ShouldBe(90);

        lease1.Dispose();
        lease1.Dispose();
        lease1.Dispose();

        budget.CurrentBytes.ShouldBe(30);
        lease2.Dispose();
        budget.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public void TryReserve_ZeroBytes_SucceedsWithEmptyLease()
    {
        var budget = new GlobalInFlightByteBudget(10);

        budget.TryReserve(0, out var lease).ShouldBeTrue();
        budget.CurrentBytes.ShouldBe(0);
        lease.Dispose();
        budget.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public async Task ConcurrentReserveAndRelease_NeverExceedsCapOrLeaks()
    {
        const long cap = 1000;
        const int workers = 16;
        const int iterations = 200;
        var budget = new GlobalInFlightByteBudget(cap);
        var maxObserved = 0L;

        var tasks = Enumerable.Range(0, workers).Select(_ => Task.Run(() =>
        {
            for (var i = 0; i < iterations; i++)
            {
                if (budget.TryReserve(100, out var lease))
                {
                    using (lease)
                    {
                        var current = budget.CurrentBytes;
                        long prev;
                        do
                        {
                            prev = Volatile.Read(ref maxObserved);
                        } while (current > prev && Interlocked.CompareExchange(ref maxObserved, current, prev) != prev);
                    }
                }
            }
        })).ToArray();

        await Task.WhenAll(tasks);

        maxObserved.ShouldBeLessThanOrEqualTo(cap);
        budget.CurrentBytes.ShouldBe(0);
    }
}
