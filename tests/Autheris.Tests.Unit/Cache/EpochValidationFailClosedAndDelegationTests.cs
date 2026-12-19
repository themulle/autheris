namespace Autheris.Tests.Unit.Cache;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Serialization;
using Microsoft.Extensions.Caching.Memory;
using NSubstitute;
using Shouldly;
using StackExchange.Redis;
using Xunit;

public sealed class EpochValidationFailClosedAndDelegationTests
{
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private static readonly Sid UserSid = new("S-1-5-21-1-2-3-1001");

    [Fact]
    public async Task Default_AreEpochsValidAsync_fails_closed_for_every_checked_table()
    {
        IEpochValidationService service = new MinimalEpochService();
        var second = new TableIdentifier("sales", "dbo", "customers");

        var results = await service.AreEpochsValidAsync(
        [
            new EpochCheck(Orders, CachedEpoch: 1, IsHighlySensitive: false),
            new EpochCheck(second, CachedEpoch: 1, IsHighlySensitive: false, IsDelegatedSource: true)
        ]);

        results.Count.ShouldBe(2);
        results[Orders].ShouldBeFalse();
        results[second].ShouldBeFalse();
    }

    [Fact]
    public async Task ConsentCacheService_propagates_IsDelegatedSource_on_single_L1_and_batch_validations()
    {
        var memoryCache = new MemoryCache(new MemoryCacheOptions());
        var epochs = Substitute.For<IEpochValidationService>();
        var eventBus = Substitute.For<IEventBus>();
        epochs.GetCurrentEpochAsync(Orders, Arg.Any<CancellationToken>()).Returns(7L);
        epochs.IsEpochValidAsync(Orders, 7L, true, Arg.Any<CancellationToken>()).Returns(true);
        epochs.AreEpochsValidAsync(Arg.Any<IReadOnlyList<EpochCheck>>(), Arg.Any<CancellationToken>())
            .Returns(new Dictionary<TableIdentifier, bool> { [Orders] = true });

        using var cache = new ConsentCacheService(memoryCache, epochs, eventBus);
        var decision = TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
        var snapshot = new ConsentCacheLoadSnapshot(Epoch: 7L, IsDelegatedSource: true);

        await cache.SetCachedDecisionAsync(UserSid, Orders, decision, TimeSpan.FromMinutes(5), "ctx", snapshot);

        var single = await cache.GetCachedDecisionAsync(UserSid, Orders, "ctx");
        single.ShouldNotBeNull();
        await epochs.Received(1).IsEpochValidAsync(Orders, 7L, true, Arg.Any<CancellationToken>());

        var batch = await cache.GetCachedDecisionsAsync(UserSid, [Orders], "ctx");
        batch[Orders].ShouldNotBeNull();
        await epochs.Received(1).AreEpochsValidAsync(
            Arg.Is<IReadOnlyList<EpochCheck>>(checks =>
                checks.Count == 1 && checks[0].Table == Orders && checks[0].CachedEpoch == 7L && checks[0].IsDelegatedSource),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ConsentCacheService_propagates_IsDelegatedSource_from_L2_and_preserves_on_L1_promotion()
    {
        var epochs = Substitute.For<IEpochValidationService>();
        var eventBus = Substitute.For<IEventBus>();
        var serializer = new MemoryPackCacheSerializer();
        var mux = Substitute.For<IConnectionMultiplexer>();
        var db = Substitute.For<IDatabase>();
        mux.IsConnected.Returns(true);
        mux.GetDatabase(Arg.Any<int>(), Arg.Any<object>()).Returns(db);
        db.HashGetAsync(Arg.Any<RedisKey>(), Arg.Any<RedisValue>(), Arg.Any<CommandFlags>())
            .Returns(Task.FromResult(RedisValue.Null));

        epochs.GetCurrentEpochAsync(Orders, Arg.Any<CancellationToken>()).Returns(9L);
        epochs.IsEpochValidAsync(Orders, 9L, true, Arg.Any<CancellationToken>()).Returns(true);

        var secrets = Substitute.For<IKeyVaultSecretProvider>();
        secrets.GetSecretBytes(Arg.Any<string>()).Returns(new byte[32]);
        var options = Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions
        {
            Caching = new Autheris.Domain.Options.CachingOptions
            {
                Redis = new Autheris.Domain.Options.RedisOptions { L2IntegrityKeyVaultRef = "l2-test-key" }
            }
        });

        using var reader = new ConsentCacheService(
            new MemoryCache(new MemoryCacheOptions()), epochs, eventBus,
            options: options, serializer: serializer, multiplexer: mux, secretProvider: secrets);

        var decision = TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
        var validUntil = DateTimeOffset.UtcNow.AddMinutes(5);
        var envelope = CachedConsentEnvelope.FromDecision(
            decision,
            epoch: 9L,
            Autheris.Domain.Security.RestrictedScopePolicy.Default.Fingerprint,
            validUntil,
            clusterGlobalGeneration: 0,
            isDelegatedSource: true);
        var bytes = serializer.Serialize(envelope);

        db.StringGetAsync(Arg.Any<RedisKey>(), Arg.Any<CommandFlags>())
            .Returns(ci => Task.FromResult((RedisValue)reader.ProtectL2Payload(ci.Arg<RedisKey>().ToString(), bytes, validUntil)));

        var fromL2 = await reader.GetCachedDecisionAsync(UserSid, Orders, "ctx");
        fromL2.ShouldNotBeNull();
        var promotedL1 = await reader.GetCachedDecisionAsync(UserSid, Orders, "ctx");
        promotedL1.ShouldNotBeNull();

        await epochs.Received(2).IsEpochValidAsync(Orders, 9L, true, Arg.Any<CancellationToken>());
    }

    private sealed class MinimalEpochService : IEpochValidationService
    {
        public Task<bool> IsEpochValidAsync(TableIdentifier table, long cachedEpoch, CancellationToken ct = default) => Task.FromResult(true);
        public Task InvalidateEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.CompletedTask;
        public Task<long> GetCurrentEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<IReadOnlyDictionary<TableIdentifier, long>> GetCurrentEpochsAsync(IEnumerable<TableIdentifier> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, long>>(new Dictionary<TableIdentifier, long>());
    }
}
