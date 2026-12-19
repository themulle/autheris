namespace Autheris.Tests.Unit.Security.SingleDomain;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Messaging;
using Microsoft.Extensions.Caching.Memory;
using Shouldly;
using Xunit;

/// <summary>
/// The consent decision cache has one global invalidation generation: a full invalidation (governance change event or explicit clear)
/// reaches every cached decision of every subject, table and context, and a decision loaded before the invalidation is never cached
/// afterwards.
/// </summary>
[Trait("Category", "Security")]
public sealed class ConsentCacheGlobalInvalidationSecurityTests
{
    private static readonly Sid[] Subjects =
    [
        new("S-1-5-21-1851-11-11-1001"),
        new("S-1-5-21-1851-11-11-1002"),
        new("corp-oidc|user-42"),
    ];

    private static readonly TableIdentifier[] Tables =
    [
        new("prod", "sales", "orders"),
        new("prod", "hr", "salaries"),
        new("lake", "finance", "ledger"),
    ];

    private static readonly string?[] ContextHashes = [null, "ctx-a", "ctx-b"];

    [Fact]
    [Trait("Category", "Security")]
    public async Task ConsentCache_GlobalInvalidation_EvictsAllEntries()
    {
        using var memory = new MemoryCache(new MemoryCacheOptions());
        await using var bus = new InProcessChannelEventBus();
        using var cache = new ConsentCacheService(memory, new FixedEpochService(), bus);

        await FillAsync(cache);
        (await CountHitsAsync(cache)).ShouldBe(Subjects.Length * Tables.Length * ContextHashes.Length, "precondition: every decision is cached");

        // The governance change path drives every registered cache through IGovernanceCacheInvalidator.
        IGovernanceCacheInvalidator invalidator = cache;
        invalidator.InvalidateAll();

        (await CountHitsAsync(cache)).ShouldBe(0);
        foreach (var table in Tables)
        {
            cache.GetTrackedKeyCount(table).ShouldBe(0);
        }

        // The explicit clear reaches every entry as well.
        await FillAsync(cache);
        await cache.ClearL1CacheAsync();
        (await CountHitsAsync(cache)).ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ConsentCache_GlobalInvalidation_DuringLoad_DecisionIsNotCached()
    {
        using var memory = new MemoryCache(new MemoryCacheOptions());
        await using var bus = new InProcessChannelEventBus();
        using var cache = new ConsentCacheService(memory, new FixedEpochService(), bus);
        var subject = Subjects[0];
        var table = Tables[1];

        // A decision computed from consents loaded before a revocation must not be cached after it.
        var snapshot = await cache.GetLoadSnapshotAsync(table);
        cache.InvalidateAll();
        await cache.SetCachedDecisionAsync(subject, table, Allowed(table), TimeSpan.FromMinutes(10), contextHash: null, snapshot);

        (await cache.GetCachedDecisionAsync(subject, table)).ShouldBeNull();
    }

    private static async Task FillAsync(ConsentCacheService cache)
    {
        foreach (var subject in Subjects)
        {
            foreach (var table in Tables)
            {
                foreach (var contextHash in ContextHashes)
                {
                    await cache.SetCachedDecisionAsync(subject, table, Allowed(table), TimeSpan.FromMinutes(10), contextHash);
                }
            }
        }
    }

    private static async Task<int> CountHitsAsync(ConsentCacheService cache)
    {
        var hits = 0;
        foreach (var subject in Subjects)
        {
            foreach (var table in Tables)
            {
                foreach (var contextHash in ContextHashes)
                {
                    if (await cache.GetCachedDecisionAsync(subject, table, contextHash) is not null)
                    {
                        hits++;
                    }
                }
            }
        }

        return hits;
    }

    private static TableAccessDecision Allowed(TableIdentifier table) =>
        TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

    /// <summary>Every table stays at epoch 1, so only the invalidation generation can make an entry stale.</summary>
    private sealed class FixedEpochService : IEpochValidationService
    {
        public Task<bool> IsEpochValidAsync(TableIdentifier table, long cachedEpoch, CancellationToken ct = default) => Task.FromResult(cachedEpoch == 1);

        public ValueTask<IReadOnlyDictionary<TableIdentifier, bool>> AreEpochsValidAsync(IReadOnlyList<EpochCheck> checks, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, bool>>(checks.ToDictionary(c => c.Table, c => c.CachedEpoch == 1));

        public Task InvalidateEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.CompletedTask;

        public Task<long> GetCurrentEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(1L);

        public Task<IReadOnlyDictionary<TableIdentifier, long>> GetCurrentEpochsAsync(IEnumerable<TableIdentifier> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, long>>(tables.Distinct().ToDictionary(t => t, _ => 1L));
    }
}
