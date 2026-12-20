namespace Autheris.Tests.Unit.State;

using System;
using System.Threading.Tasks;
using Autheris.Application.State;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>#2011 H-2: expired keys of the in-memory cluster state are removed even when nobody reads them again.</summary>
public sealed class InMemoryClusterStateProviderSweepTests
{
    [Fact]
    public async Task ExpiredKeys_ThatAreNeverReadAgain_AreSweptOnLaterWrites()
    {
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-20T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        var provider = new InMemoryClusterStateProvider(time);

        for (var i = 0; i < 500; i++)
        {
            await provider.SetAsync($"short:{i}", "value", TimeSpan.FromSeconds(30));
        }

        await provider.SetAsync("long", "value", TimeSpan.FromHours(1));
        await provider.IncrementAsync("counter", 1, TimeSpan.FromSeconds(30));
        provider.EntryCount.ShouldBe(502);

        time.Advance(InMemoryClusterStateProvider.SweepInterval + TimeSpan.FromSeconds(31));
        await provider.SetAsync("trigger", "value", TimeSpan.FromMinutes(5));

        provider.EntryCount.ShouldBe(2);
        (await provider.GetAsync<string>("long")).ShouldBe("value");
        (await provider.GetAsync<string>("trigger")).ShouldBe("value");
    }

    [Fact]
    public async Task Sweep_RunsAtMostOncePerInterval()
    {
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-20T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        var provider = new InMemoryClusterStateProvider(time);

        time.Advance(InMemoryClusterStateProvider.SweepInterval);
        await provider.SetAsync("first", "value", TimeSpan.FromSeconds(1));

        // The previous write swept; the expired key stays until the next interval has passed.
        time.Advance(TimeSpan.FromSeconds(2));
        await provider.SetAsync("second", "value", TimeSpan.FromHours(1));
        provider.EntryCount.ShouldBe(2);

        time.Advance(InMemoryClusterStateProvider.SweepInterval);
        await provider.SetIfNotExistsAsync("third", "value", TimeSpan.FromHours(1));
        provider.EntryCount.ShouldBe(2);
        (await provider.GetAsync<string>("first")).ShouldBeNull();
    }

    [Fact]
    public async Task KeysWithoutExpiry_AreNeverSwept()
    {
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-20T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        var provider = new InMemoryClusterStateProvider(time);

        await provider.SetAsync("forever", "value", TimeSpan.Zero);
        time.Advance(TimeSpan.FromDays(30));
        await provider.SetAsync("trigger", "value", TimeSpan.FromMinutes(1));

        (await provider.GetAsync<string>("forever")).ShouldBe("value");
    }
}
