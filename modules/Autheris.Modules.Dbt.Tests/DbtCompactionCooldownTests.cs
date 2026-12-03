using System;
using System.Threading;
using Shouldly;
using Xunit;

namespace Autheris.Modules.Dbt.Tests;

public sealed class DbtCompactionCooldownTests
{
    [Fact]
    public void TryClaimCompactionWindow_AllowsFirstClaimEvenWhenUptimeBelowCooldown()
    {
        var lastTick = long.MinValue;
        const long cooldownMs = 300_000;

        DbtEndpoints.TryClaimCompactionWindow(1_000, ref lastTick, cooldownMs).ShouldBeTrue();
        Volatile.Read(ref lastTick).ShouldBe(1_000);
    }

    [Fact]
    public void TryClaimCompactionWindow_SuppressesRepeatedClaimsUntilCooldownElapses()
    {
        var lastTick = long.MinValue;
        const long cooldownMs = 300_000;

        DbtEndpoints.TryClaimCompactionWindow(10_000, ref lastTick, cooldownMs).ShouldBeTrue();
        DbtEndpoints.TryClaimCompactionWindow(10_001, ref lastTick, cooldownMs).ShouldBeFalse();
        DbtEndpoints.TryClaimCompactionWindow(309_999, ref lastTick, cooldownMs).ShouldBeFalse();

        DbtEndpoints.TryClaimCompactionWindow(310_000, ref lastTick, cooldownMs).ShouldBeTrue();
        Volatile.Read(ref lastTick).ShouldBe(310_000);
    }

    [Fact]
    public void CompactionCooldown_IsFiveMinutes()
    {
        DbtEndpoints.CompactionCooldown.ShouldBe(TimeSpan.FromMinutes(5));
    }
}
