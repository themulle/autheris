using System.Reflection;
using System.Text.Json;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Cache;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using StackExchange.Redis;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Caching;

[Trait("Category", "Security")]
public sealed class GovernanceEpochProviderTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 22, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Epoch_is_cached_within_poll_interval_and_refetched_after_bound()
    {
        var time = new FakeTimeProvider(T0);
        var store = new FakeEpochStore();
        store.SetEpoch(1);
        using var provider = new GovernanceEpochProvider(
            store,
            Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 2 }),
            timeProvider: time);

        var advanced = 0;
        using var _ = provider.OnEpochAdvanced(() => advanced++);

        (await provider.GetEpochAsync()).ShouldBe(1L);
        store.GetCalls().ShouldBe(1);

        time.Advance(TimeSpan.FromMilliseconds(1900));
        store.SetEpoch(2);
        (await provider.GetEpochAsync()).ShouldBe(1L);
        store.GetCalls().ShouldBe(1);
        advanced.ShouldBe(0);

        time.Advance(TimeSpan.FromMilliseconds(150));
        (await provider.GetEpochAsync()).ShouldBe(2L);
        store.GetCalls().ShouldBe(2);
        advanced.ShouldBe(1);
    }

    [Fact]
    public async Task Store_failure_fails_closed_without_serving_stale_epoch()
    {
        var time = new FakeTimeProvider(T0);
        var store = new FakeEpochStore();
        store.SetEpoch(5);
        using var provider = new GovernanceEpochProvider(
            store,
            Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 2 }),
            timeProvider: time);

        (await provider.GetEpochAsync()).ShouldBe(5L);

        time.Advance(TimeSpan.FromSeconds(3));
        store.Failure = new InvalidOperationException("governance db unavailable");

        await Should.ThrowAsync<InvalidOperationException>(() => provider.GetEpochAsync().AsTask());

        store.Failure = null;
        store.SetEpoch(-1);
        await Should.ThrowAsync<InvalidOperationException>(() => provider.GetEpochAsync().AsTask());
    }

    [Fact]
    public async Task Change_notification_evicts_epoch_immediately_before_poll_interval()
    {
        var time = new FakeTimeProvider(T0);
        var store = new FakeEpochStore();
        store.SetEpoch(1);
        using var channel = new RedisGovernanceChangeChannel(multiplexer: null, timeProvider: time);
        using var provider = new GovernanceEpochProvider(
            store,
            Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 30 }),
            channel,
            time);

        var advanced = 0;
        using var _ = provider.OnEpochAdvanced(() => advanced++);

        (await provider.GetEpochAsync()).ShouldBe(1L);
        store.GetCalls().ShouldBe(1);

        time.Advance(TimeSpan.FromMilliseconds(50));
        store.SetEpoch(2);
        await channel.NotifyAsync(new GovernanceChangeEvent(2, null, time.GetUtcNow()));

        advanced.ShouldBeGreaterThanOrEqualTo(1);
        (await provider.GetEpochAsync()).ShouldBe(2L);
        store.GetCalls().ShouldBe(2);
    }

    [Fact]
    public async Task RedisGovernanceChangeChannel_corrupt_or_empty_payload_triggers_full_invalidation_and_hosted_service_fails_closed()
    {
        var time = new FakeTimeProvider(T0);
        var store = new FakeEpochStore();
        store.SetEpoch(1);

        var redisStub = new FakeRedisPubSub();
        using var channel = new RedisGovernanceChangeChannel(redisStub.CreateMultiplexer(), timeProvider: time);
        using var provider = new GovernanceEpochProvider(
            store,
            Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }),
            timeProvider: time);
        var countingTarget = new CountingInvalidator();
        using var hosted = new GovernanceCacheInvalidationHostedService(channel, [provider, countingTarget]);
        await hosted.StartAsync(CancellationToken.None);

        (await provider.GetEpochAsync()).ShouldBe(1L);

        store.SetEpoch(2);

        // Publish pushes JSON payload on the Redis channel.
        var tableId = Guid.NewGuid();
        await channel.NotifyAsync(new GovernanceChangeEvent(2, tableId, time.GetUtcNow()));
        redisStub.PublishedPayloads.Count.ShouldBe(1);
        var published = JsonSerializer.Deserialize<GovernanceChangeEvent>(redisStub.PublishedPayloads[0]);
        published.ShouldNotBeNull();
        published.TableId.ShouldBe(tableId);

        countingTarget.InvalidateAllCalls.ShouldBeGreaterThanOrEqualTo(1);
        (await provider.GetEpochAsync()).ShouldBe(2L);
        store.GetCalls().ShouldBe(2);

        store.SetEpoch(3);

        // Corrupt / empty / unparseable Redis pub-sub payloads fail closed to full invalidation.
        foreach (var badPayload in new RedisValue[]
                 {
                     RedisValue.EmptyString,
                     "{corrupt-json",
                     "{\"Epoch\":\"not-a-number\",\"OccurredAtUtc\":\"2026-11-22T12:00:00Z\"}"
                 })
        {
            var priorCount = countingTarget.InvalidateAllCalls;
            redisStub.Deliver(badPayload);
            countingTarget.InvalidateAllCalls.ShouldBeGreaterThan(priorCount);
        }

        (await provider.GetEpochAsync()).ShouldBe(3L);
        store.GetCalls().ShouldBe(3);

        await hosted.StopAsync(CancellationToken.None);
    }

    private sealed class FakeEpochStore : IGovernanceEpochStore
    {
        private long _epoch;
        private int _calls;

        public Exception? Failure { get; set; }

        public void SetEpoch(long epoch) => Interlocked.Exchange(ref _epoch, epoch);
        public int GetCalls() => Volatile.Read(ref _calls);

        public Task<long> GetEpochAsync(CancellationToken ct = default)
        {
            Interlocked.Increment(ref _calls);
            if (Failure is { } ex)
            {
                return Task.FromException<long>(ex);
            }

            return Task.FromResult(Interlocked.Read(ref _epoch));
        }

        public Task<long> BumpEpochAsync(CancellationToken ct = default) =>
            Task.FromResult(Interlocked.Increment(ref _epoch));
    }

    private sealed class CountingInvalidator : IGovernanceCacheInvalidator
    {
        public int InvalidateAllCalls { get; private set; }
        public void InvalidateAll() => InvalidateAllCalls++;
    }

    public sealed class FakeRedisPubSub
    {
        private Action<RedisChannel, RedisValue>? _handler;
        public List<string> PublishedPayloads { get; } = [];

        public IConnectionMultiplexer CreateMultiplexer()
        {
            var subscriber = DispatchProxy.Create<ISubscriber, SubscriberProxy>();
            ((SubscriberProxy)(object)subscriber).Owner = this;

            var mux = DispatchProxy.Create<IConnectionMultiplexer, MultiplexerProxy>();
            ((MultiplexerProxy)(object)mux).Subscriber = subscriber;
            return mux;
        }

        public void Deliver(RedisValue payload) =>
            _handler?.Invoke(RedisChannel.Literal(RedisGovernanceChangeChannel.ChannelName), payload);

        public class MultiplexerProxy : DispatchProxy
        {
            public ISubscriber Subscriber { get; set; } = null!;

            protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod?.Name switch
            {
                "get_IsConnected" => true,
                nameof(IConnectionMultiplexer.GetSubscriber) => Subscriber,
                _ => null
            };
        }

        public class SubscriberProxy : DispatchProxy
        {
            public FakeRedisPubSub Owner { get; set; } = null!;

            protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            {
                switch (targetMethod?.Name)
                {
                    case nameof(ISubscriber.Subscribe):
                        Owner._handler = (Action<RedisChannel, RedisValue>?)args?[1];
                        return null;
                    case nameof(ISubscriber.Unsubscribe):
                        Owner._handler = null;
                        return null;
                    case nameof(ISubscriber.PublishAsync):
                        Owner.PublishedPayloads.Add(((RedisValue)args![1]!).ToString());
                        return Task.FromResult(1L);
                    default:
                        return null;
                }
            }
        }
    }
}
