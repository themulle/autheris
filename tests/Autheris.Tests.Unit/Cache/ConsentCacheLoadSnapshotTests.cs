namespace Autheris.Tests.Unit.Cache;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Messaging;
using Autheris.Infrastructure.Serialization;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using StackExchange.Redis;
using Xunit;
using FakeRedisState = Autheris.Tests.Unit.Security.Issue1097CacheInvalidationSecurityTests.FakeRedisState;

/// <summary>
/// #1553: the consent decision cache captures the state a decision depends on (table epoch, local and cluster invalidation
/// generations, catalog version) before the consents are loaded, and never caches or shares a decision whose state moved.
/// </summary>
[Trait("Category", "Security")]
public sealed class ConsentCacheLoadSnapshotTests
{
    private static readonly Sid User = new("S-1-5-21-1553-1-1-1001");
    private static readonly TableIdentifier Orders = new("prod", "sales", "orders");

    [Fact]
    [Trait("Category", "Security")]
    public async Task TenantInvalidatedDuringLoad_DecisionIsNotServedFromL1OrL2()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var redis = new FakeRedisState();
        var mux = redis.CreateMultiplexer();
        var epochs = new CountingEpochService();
        using var node = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);
        using var peer = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);
        var repo = new BlockingConsentRepository(AllowConsent(clock.GetUtcNow()));
        var policy = new TableAccessPolicy(repo, new ConsentResolutionService(), node, new GatewayOptions(), NullMandatoryRowFilterResolver.Instance);
        var query = new TableAccessQuery(User, new HashSet<Sid>(), new HashSet<string>(StringComparer.OrdinalIgnoreCase), Metadata());

        var decide = policy.DecideAsync(query, CancellationToken.None);
        await repo.Entered.Task.WaitAsync(TimeSpan.FromSeconds(30));

        // A schema-wide revoke commits while the consents are loaded: only the tenant generations move, no table epoch.
        node.InvalidateAll();
        repo.Release.SetResult();
        (await decide.WaitAsync(TimeSpan.FromSeconds(30))).IsAllowed.ShouldBeTrue("the in-flight decision was computed before the revoke");

        (await node.GetCachedDecisionAsync(User, Orders)).ShouldBeNull("the pre-revoke ALLOW must not be cached in L1");
        (await peer.GetCachedDecisionAsync(User, Orders)).ShouldBeNull("the pre-revoke ALLOW must not be shared through L2");
        redis.StringCount.ShouldBe(0);

        repo.Release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        repo.Release.SetResult();
        await policy.DecideAsync(query, CancellationToken.None);
        repo.Calls.ShouldBe(2, "the next decision is evaluated from the governance store again");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PeerInvalidatedTenantDuringLoad_L2EntryIsStaleClusterWide()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var redis = new FakeRedisState();
        var mux = redis.CreateMultiplexer();
        var epochs = new CountingEpochService();
        using var writer = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);
        using var revoker = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);
        using var reader = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);

        var snapshot = await writer.GetLoadSnapshotAsync(Orders);

        // The revoke happens on another node: the cluster generation moves before this node has seen the change event.
        revoker.InvalidateAll();
        await writer.SetCachedDecisionAsync(User, Orders, Allowed(), TimeSpan.FromMinutes(10), null, snapshot);

        (await reader.GetCachedDecisionAsync(User, Orders)).ShouldBeNull("the L2 entry carries the cluster generation from before the load");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ClusterGenerationsUnreadable_DecisionIsNotWrittenToL2()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var redis = new FakeRedisState();
        var mux = redis.CreateMultiplexer();
        var epochs = new CountingEpochService();
        using var writer = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);
        using var reader = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);

        redis.FailHashGet = true;
        var snapshot = await writer.GetLoadSnapshotAsync(Orders);
        redis.FailHashGet = false;

        snapshot.ShouldNotBeNull();
        snapshot.Value.ClusterGenerationsKnown.ShouldBeFalse();
        await writer.SetCachedDecisionAsync(User, Orders, Allowed(), TimeSpan.FromMinutes(10), null, snapshot);

        redis.StringCount.ShouldBe(0);
        (await reader.GetCachedDecisionAsync(User, Orders)).ShouldBeNull();
        (await writer.GetCachedDecisionAsync(User, Orders)).ShouldNotBeNull("the node-local entry is still usable");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task EpochOrCatalogMovedDuringLoad_DecisionIsNotCached()
    {
        var epochs = new CountingEpochService();
        var catalog = new MutableCatalogVersionProvider(new CatalogVersion(1, 1));
        using var cache = new ConsentCacheService(
            new MemoryCache(new MemoryCacheOptions()), epochs, new InProcessChannelEventBus(), catalogVersionProvider: catalog);

        var snapshot = await cache.GetLoadSnapshotAsync(Orders);
        catalog.Version = new CatalogVersion(1, 2);
        await cache.SetCachedDecisionAsync(User, Orders, Allowed(), TimeSpan.FromMinutes(10), null, snapshot);
        cache.GetTrackedKeyCount(Orders).ShouldBe(0);

        snapshot = await cache.GetLoadSnapshotAsync(Orders);
        epochs.Epoch++;
        await cache.SetCachedDecisionAsync(User, Orders, Allowed(), TimeSpan.FromMinutes(10), null, snapshot);
        cache.GetTrackedKeyCount(Orders).ShouldBe(0);

        snapshot = await cache.GetLoadSnapshotAsync(Orders);
        await cache.SetCachedDecisionAsync(User, Orders, Allowed(), TimeSpan.FromMinutes(10), null, snapshot);
        (await cache.GetCachedDecisionAsync(User, Orders)).ShouldNotBeNull("an unchanged snapshot is cached under the current catalog version");
    }

    private static TableAccessDecision Allowed() =>
        TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

    private static TableMetadata Metadata() => new()
    {
        Identifier = Orders,
        Table = new Table { Id = Guid.NewGuid(), SourceName = "prod", SchemaName = "sales", TableName = "orders", SourceType = "PostgreSql", IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
    };

    private static Consent AllowConsent(DateTimeOffset now) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = Orders,
        GranteeType = GranteeType.User,
        GranteeSid = User,
        Effect = ConsentEffect.Allow,
        ValidFrom = now.AddDays(-1),
        ValidTo = now.AddDays(1),
        ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
    };

    internal sealed class CountingEpochService : IEpochValidationService
    {
        public long Epoch { get; set; } = 1;

        public int Invalidations { get; private set; }

        public Task<bool> IsEpochValidAsync(TableIdentifier table, long cachedEpoch, CancellationToken ct = default) => Task.FromResult(cachedEpoch == Epoch);

        public ValueTask<IReadOnlyDictionary<TableIdentifier, bool>> AreEpochsValidAsync(IReadOnlyList<EpochCheck> checks, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, bool>>(checks.ToDictionary(c => c.Table, c => c.CachedEpoch == Epoch));

        public Task InvalidateEpochAsync(TableIdentifier table, CancellationToken ct = default)
        {
            Invalidations++;
            return Task.CompletedTask;
        }

        public Task<long> GetCurrentEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(Epoch);

        public Task<IReadOnlyDictionary<TableIdentifier, long>> GetCurrentEpochsAsync(IEnumerable<TableIdentifier> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, long>>(tables.ToDictionary(t => t, _ => Epoch));
    }

    private sealed class MutableCatalogVersionProvider(CatalogVersion version) : ICatalogVersionProvider
    {
        public CatalogVersion Version { get; set; } = version;

        public ValueTask<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) => ValueTask.FromResult(Version);

        public Task<string> GetVersionAsync(CancellationToken ct = default) => Task.FromResult(Version.Formatted);
    }

    /// <summary>Consent store whose subject read blocks until the test releases it.</summary>
    private sealed class BlockingConsentRepository(Consent consent) : IConsentRepository
    {
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Release { get; set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int Calls { get; private set; }

        public async Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(
            IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default)
        {
            Calls++;
            Entered.TrySetResult();
            await Release.Task.ConfigureAwait(false);
            return [consent];
        }

        public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<Consent> CreateConsentAsync(Consent consentToCreate, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) => Task.FromResult<Consent?>(null);
        public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<IReadOnlyList<Consent>> GetActiveSystemConsentsAsync(SystemConsentOwner owner, DateTimeOffset atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<bool> RevokeSystemConsentAsync(Guid consentId, SystemConsentOwner owner, Sid revokedBySid, string reason, CancellationToken ct = default) => Task.FromResult(false);
        public Task<ConsentPage> GetConsentPageAsync(ConsentPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RevokeSystemConsentByIdAsync(Guid consentId, Sid revokedBySid, string reason, Autheris.Application.Common.Interfaces.SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
