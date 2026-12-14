using Autheris.Application.Governance.Caching;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Caching;

/// <summary>
/// One failing cache target never leaves the targets after it stale: the hosted service falls back to a full invalidation of the failing
/// target, and when that fails as well it logs and continues with the next target.
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernanceCacheInvalidationHostedServiceTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Target_failing_also_its_full_invalidation_does_not_stop_later_targets_on_a_change_event()
    {
        var notifier = new LocalNotifier();
        var broken = new RecordingTarget(throwOnAll: true);
        var consent = new RecordingTarget();
        var epoch = new RecordingTarget();
        using var hosted = new GovernanceCacheInvalidationHostedService(notifier, [broken, consent, epoch]);
        await hosted.StartAsync(CancellationToken.None);

        await notifier.NotifyAsync(new GovernanceChangeEvent(2, null, T0));

        broken.AllCalls.ShouldBe(2);
        consent.AllCalls.ShouldBe(1);
        epoch.AllCalls.ShouldBe(1);
    }

    [Fact]
    public async Task Handler_error_falls_back_to_full_invalidation_of_that_target_only()
    {
        var notifier = new LocalNotifier();
        var flaky = new RecordingTarget(throwOnFirstCall: true);
        var healthy = new RecordingTarget();
        using var hosted = new GovernanceCacheInvalidationHostedService(notifier, [flaky, healthy]);
        await hosted.StartAsync(CancellationToken.None);

        await notifier.NotifyAsync(new GovernanceChangeEvent(1, null, T0));

        // The first call fails, the fallback full invalidation succeeds; the healthy target is invalidated exactly once.
        flaky.AllCalls.ShouldBe(2);
        healthy.AllCalls.ShouldBe(1);
    }

    [Fact]
    public async Task Target_failing_its_full_invalidation_does_not_stop_later_targets_on_a_full_event()
    {
        var notifier = new LocalNotifier();
        var broken = new RecordingTarget(throwOnAll: true);
        var consent = new RecordingTarget();
        var protection = new RecordingTarget();
        using var hosted = new GovernanceCacheInvalidationHostedService(notifier, [broken, consent, protection]);
        await hosted.StartAsync(CancellationToken.None);

        await notifier.NotifyAsync(GovernanceChangeEvent.All(T0));

        // The full event calls InvalidateAll once and the fallback once more; both fail and the loop continues.
        broken.AllCalls.ShouldBe(2);
        consent.AllCalls.ShouldBe(1);
        protection.AllCalls.ShouldBe(1);
    }

    private sealed class RecordingTarget(bool throwOnAll = false, bool throwOnFirstCall = false) : IGovernanceCacheInvalidator
    {
        public int AllCalls { get; private set; }

        public void InvalidateAll()
        {
            AllCalls++;
            if (throwOnAll || (throwOnFirstCall && AllCalls == 1))
            {
                throw new InvalidOperationException("simulated full invalidation fault");
            }
        }
    }

    private sealed class LocalNotifier : IGovernanceChangeNotifier
    {
        private readonly List<Action<GovernanceChangeEvent>> _handlers = [];

        public Task NotifyAsync(GovernanceChangeEvent change, CancellationToken ct = default)
        {
            foreach (var handler in _handlers.ToArray())
            {
                handler(change);
            }

            return Task.CompletedTask;
        }

        public IDisposable Subscribe(Action<GovernanceChangeEvent> handler)
        {
            _handlers.Add(handler);
            return new Unsubscriber(() => _handlers.Remove(handler));
        }

        private sealed class Unsubscriber(Action dispose) : IDisposable
        {
            public void Dispose() => dispose();
        }
    }
}
