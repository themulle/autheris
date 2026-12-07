namespace Autheris.Tests.Unit.Infrastructure;

using System;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Infrastructure.Idempotency;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class InMemoryIdempotencyStoreCapTests
{
    private sealed record Payload(string Value);

    [Fact]
    public async Task A_full_store_refuses_new_reservations_but_keeps_existing_ones()
    {
        var store = new InMemoryIdempotencyStore(2, new FakeTimeProvider());
        (await store.SetIfNotExistsAsync("a", new Payload("1"), TimeSpan.FromHours(1))).ShouldBeTrue();
        (await store.SetIfNotExistsAsync("b", new Payload("2"), TimeSpan.FromHours(1))).ShouldBeTrue();

        await Should.ThrowAsync<IdempotencyStoreCapacityException>(() => store.SetIfNotExistsAsync("c", new Payload("3"), TimeSpan.FromHours(1)));

        (await store.GetAsync<Payload>("a"))!.Value.ShouldBe("1");
        (await store.SetIfNotExistsAsync("a", new Payload("x"), TimeSpan.FromHours(1))).ShouldBeFalse();
        await store.SetAsync("a", new Payload("finalized"), TimeSpan.FromHours(1));
    }

    [Fact]
    public async Task The_full_sweep_at_the_cap_is_rate_limited_to_once_per_second()
    {
        var clock = new FakeTimeProvider();
        var store = new InMemoryIdempotencyStore(1, clock);
        await store.SetIfNotExistsAsync("a", new Payload("1"), TimeSpan.FromMilliseconds(100));

        // The first refusal at a live entry sweeps once (nothing expired yet).
        clock.Advance(TimeSpan.FromMilliseconds(50));
        await Should.ThrowAsync<IdempotencyStoreCapacityException>(() => store.SetIfNotExistsAsync("b", new Payload("2"), TimeSpan.FromHours(1)));

        // The entry is expired now, but the sweep ran less than a second ago, so the store still refuses.
        clock.Advance(TimeSpan.FromMilliseconds(500));
        await Should.ThrowAsync<IdempotencyStoreCapacityException>(() => store.SetIfNotExistsAsync("b", new Payload("2"), TimeSpan.FromHours(1)));

        // After the interval the sweep runs again, evicts the expired entry, and the reservation succeeds.
        clock.Advance(TimeSpan.FromSeconds(1));
        (await store.SetIfNotExistsAsync("b", new Payload("2"), TimeSpan.FromHours(1))).ShouldBeTrue();
    }
}
