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

    [Fact]
    [Trait("Category", "Security")]
    public void Reservation_ChargesInGrants_AndReleaseAllReturnsEverything()
    {
        var budget = new GlobalInFlightByteBudget(10L * 1024 * 1024);
        using var reservation = budget.OpenReservation();

        reservation.Charge(10);
        budget.CurrentBytes.ShouldBe(GlobalInFlightByteBudget.InFlightByteReservation.GrantBytes);
        reservation.ChargeValue("abcd");
        reservation.ChargeValue(new byte[3]);
        reservation.ChargeValue(null);
        reservation.ChargedBytes.ShouldBe(10 + 8 + 3);
        budget.CurrentBytes.ShouldBe(GlobalInFlightByteBudget.InFlightByteReservation.GrantBytes);

        reservation.ReleaseAll();
        budget.CurrentBytes.ShouldBe(0);
        reservation.ChargedBytes.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Reservation_WhenBudgetIsExhausted_ThrowsResultBytesLimit_AndDisposeReturnsHeldBytes()
    {
        var budget = new GlobalInFlightByteBudget(1000);
        var other = budget.OpenReservation();
        other.Charge(900);

        using (var reservation = budget.OpenReservation())
        {
            reservation.Charge(100);
            var ex = Should.Throw<TrinoSqlEngine.Ast.Capabilities.SqlLimitExceededException>(() => reservation.Charge(1));
            ex.Kind.ShouldBe(TrinoSqlEngine.Ast.Capabilities.SqlLimitKind.ResultBytes);
            ex.Maximum.ShouldBe(1000);
            budget.CurrentBytes.ShouldBe(1000);
        }

        budget.CurrentBytes.ShouldBe(900);
        other.Dispose();
        budget.CurrentBytes.ShouldBe(0);
    }
}
