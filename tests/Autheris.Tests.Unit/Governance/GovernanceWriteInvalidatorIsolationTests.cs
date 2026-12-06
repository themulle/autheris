namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Shouldly;
using Xunit;

/// <summary>
/// #1553: after a committed governance write, one failing invalidation step must not skip the others: every table is bumped, the
/// catalog publish and the broadcast always run (also for a cancelled caller), and the failure is still surfaced.
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernanceWriteInvalidatorIsolationTests
{
    private static readonly TenantId Tenant = new("acme");
    private static readonly TableIdentifier[] Tables =
    [
        new("lake", "sales", "orders"),
        new("lake", "sales", "customers"),
        new("lake", "sales", "invoices")
    ];

    [Fact]
    [Trait("Category", "Security")]
    public async Task FirstTableBumpFails_RemainingTablesBumped_AndTenantBroadcastReached()
    {
        var epochs = new ScriptedEpochService(failOn: Tables[0]);
        var notifier = new RecordingNotifier();
        var target = new RecordingTarget();
        var bus = new RecordingEventBus();
        var invalidator = new GovernanceWriteInvalidator(epochs, notifier, () => [target], bus);

        var ex = await Should.ThrowAsync<InvalidOperationException>(
            () => invalidator.InvalidateTablesAsync(Tenant, Tables, new CatalogVersion(3, 4)));

        ex.Message.ShouldContain("orders");
        epochs.Bumped.ShouldBe([Tables[1], Tables[2]]);
        bus.Channels.ShouldContain(ICatalogVersionProvider.CatalogChangedEventChannel);
        notifier.Events.Single().TenantId.ShouldBe(Tenant.Value);
        target.Tenants.ShouldBe([Tenant.Value]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SeveralTableBumpsFail_AllFailuresSurfaced_AndBroadcastReached()
    {
        var epochs = new ScriptedEpochService(failOn: [Tables[0], Tables[2]]);
        var notifier = new RecordingNotifier();
        var invalidator = new GovernanceWriteInvalidator(epochs, notifier);

        var ex = await Should.ThrowAsync<AggregateException>(() => invalidator.InvalidateTablesAsync(Tenant, Tables));

        ex.InnerExceptions.Count.ShouldBe(2);
        epochs.Bumped.ShouldBe([Tables[1]]);
        notifier.Events.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CancelledCaller_StillBroadcasts()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var epochs = new ScriptedEpochService();
        var notifier = new RecordingNotifier();
        var target = new RecordingTarget();
        var invalidator = new GovernanceWriteInvalidator(epochs, notifier, () => [target]);

        await Should.ThrowAsync<OperationCanceledException>(() => invalidator.InvalidateTablesAsync(Tenant, Tables, ct: cts.Token));

        notifier.Events.Single().TenantId.ShouldBe(Tenant.Value);
        target.Tenants.ShouldBe([Tenant.Value]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvalidateWide_CancelledProfilePublish_StillBroadcasts()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var notifier = new RecordingNotifier();
        var target = new RecordingTarget();
        var bus = new RecordingEventBus();
        var invalidator = new GovernanceWriteInvalidator(changeNotifier: notifier, cacheInvalidators: () => [target], eventBus: bus);

        await Should.ThrowAsync<OperationCanceledException>(
            () => invalidator.InvalidateWideAsync(Tenant, invalidateAccessProfiles: true, ct: cts.Token));

        notifier.Events.Single().TenantId.ShouldBe(Tenant.Value);
        target.Tenants.ShouldBe([Tenant.Value]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NotifierFails_DirectTargetsStillInvalidated()
    {
        var target = new RecordingTarget();
        var invalidator = new GovernanceWriteInvalidator(changeNotifier: new RecordingNotifier { Fail = true }, cacheInvalidators: () => [target]);

        await Should.ThrowAsync<InvalidOperationException>(() => invalidator.InvalidateWideAsync(Tenant));

        target.Tenants.ShouldBe([Tenant.Value]);
    }

    [Fact]
    public async Task ManyTables_OneBroadcast_EveryTableBumped()
    {
        var epochs = new ScriptedEpochService();
        var notifier = new RecordingNotifier();
        var invalidator = new GovernanceWriteInvalidator(epochs, notifier);

        await invalidator.InvalidateTablesAsync(null, Tables);

        epochs.Bumped.ShouldBe(Tables);
        notifier.Events.Single().IsFullInvalidation.ShouldBeTrue();
    }

    private sealed class ScriptedEpochService(params TableIdentifier[] failOn) : IEpochValidationService
    {
        public List<TableIdentifier> Bumped { get; } = [];

        public Task InvalidateEpochAsync(TableIdentifier table, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            if (failOn.Contains(table))
            {
                throw new InvalidOperationException($"publish failed for {table}");
            }

            Bumped.Add(table);
            return Task.CompletedTask;
        }

        public Task<bool> IsEpochValidAsync(TableIdentifier table, long cachedEpoch, CancellationToken ct = default) => Task.FromResult(true);
        public Task<long> GetCurrentEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<IReadOnlyDictionary<TableIdentifier, long>> GetCurrentEpochsAsync(IEnumerable<TableIdentifier> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, long>>(tables.ToDictionary(t => t, _ => 1L));
    }

    private sealed class RecordingNotifier : IGovernanceChangeNotifier
    {
        public bool Fail { get; init; }

        public List<GovernanceChangeEvent> Events { get; } = [];

        public Task NotifyAsync(GovernanceChangeEvent change, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            if (Fail)
            {
                throw new InvalidOperationException("notifier failed");
            }

            Events.Add(change);
            return Task.CompletedTask;
        }

        public IDisposable Subscribe(Action<GovernanceChangeEvent> handler) => new NoopDisposable();
    }

    private sealed class RecordingTarget : IGovernanceCacheInvalidator
    {
        public List<string> Tenants { get; } = [];

        public void InvalidateTenant(string tenantId) => Tenants.Add(tenantId);

        public void InvalidateAll() => Tenants.Add("*");
    }

    private sealed class RecordingEventBus : IEventBus
    {
        public List<string> Channels { get; } = [];

        public event Action? ConnectionRestored
        {
            add { }
            remove { }
        }

        public Task PublishAsync<T>(string channel, T message, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            Channels.Add(channel);
            return Task.CompletedTask;
        }

        public IDisposable Subscribe<T>(string channel, Func<T, Task> handler) => new NoopDisposable();
        public Task<long> IncrementCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<long> GetCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(0L);
    }

    private sealed class NoopDisposable : IDisposable
    {
        public void Dispose()
        {
        }
    }
}
