namespace Autheris.Tests.Unit.Cache;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using StackExchange.Redis;
using Xunit;

/// <summary>
/// The committed policy epoch in the governance database is the source of truth for cached decisions. When the writing replica dies
/// between the commit and its Redis epoch bump, every other replica still observes the revocation through its periodic database read,
/// and a replica that cannot read the database stops confirming cached decisions once its last read is older than the bound.
/// </summary>
[Trait("Category", "Security")]
public sealed class PolicyEpochDatabaseReconciliationTests
{
    private static readonly TableIdentifier Orders = new("corp", "public", "orders");

    private static GatewayOptions Config(int reconcileSeconds = 10) => new()
    {
        Caching = new CachingOptions
        {
            Redis = new RedisOptions { InstanceName = "autheris:" },
            EpochValidation = new EpochValidationOptions { LocalStalenessBudgetMilliseconds = 0, DatabaseReconcileSeconds = reconcileSeconds },
        },
    };

    private static EpochValidationService Replica(FakeRedis redis, TimeProvider? time = null) =>
        new(Microsoft.Extensions.Options.Options.Create(Config()), new Autheris.Tests.Unit.Security.FakeEventBus(), new NotSensitive(), redis.Multiplexer, timeProvider: time);

    private static PolicyEpochDatabaseReconciler Reconciler(
        EpochValidationService replica, FakeEpochStore store, TimeProvider time, int reconcileSeconds = 10, AccessProfileCache? profiles = null) =>
        new(replica, () => store, Microsoft.Extensions.Options.Options.Create(Config(reconcileSeconds)), time,
            invalidateTenant: profiles is null ? null : profiles.InvalidateTenant, invalidateAllTenants: profiles is null ? null : profiles.InvalidateAll);

    [Fact]
    public async Task Revocation_is_observed_by_other_replica_when_redis_bump_is_lost()
    {
        var redis = new FakeRedis();
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-13T10:00:00Z", CultureInfo.InvariantCulture));
        var store = new FakeEpochStore();
        store.Commit("t-1", Orders, 2);

        var reader = Replica(redis, time);
        var reconciler = Reconciler(reader, store, time);
        await reconciler.StartAsync(CancellationToken.None);
        await reconciler.StopAsync(CancellationToken.None);
        (await reconciler.ReconcileOnceAsync(CancellationToken.None)).ShouldBeTrue();

        var cachedAt = await reader.GetCurrentEpochAsync(Orders);
        (await reader.IsEpochValidAsync(Orders, cachedAt)).ShouldBeTrue();

        // The writer commits the revocation (database epoch 3) and dies before its post-commit Redis bump: Redis did not move.
        time.Advance(TimeSpan.FromSeconds(1));
        store.Commit("t-1", Orders, 3);
        var redisBefore = redis.Get($"autheris:epoch:{Orders.ToString().ToLowerInvariant()}");
        (await reader.IsEpochValidAsync(Orders, cachedAt)).ShouldBeTrue("without the database read the stale decision is still confirmed");

        time.Advance(reconciler.Interval);
        (await reconciler.ReconcileOnceAsync(CancellationToken.None)).ShouldBeTrue();

        (await reader.IsEpochValidAsync(Orders, cachedAt)).ShouldBeFalse();
        redis.Get($"autheris:epoch:{Orders.ToString().ToLowerInvariant()}").ShouldBeGreaterThan(redisBefore);

        // A third replica that never read the database also rejects the decision: Redis moved past the lost bump.
        var bystander = Replica(redis, time);
        (await bystander.IsEpochValidAsync(Orders, cachedAt)).ShouldBeFalse();
    }

    [Fact]
    public async Task EpochValidationService_rejects_cached_decision_when_db_epoch_is_newer()
    {
        var redis = new FakeRedis();
        var replica = Replica(redis);
        await replica.ApplyDatabaseEpochsAsync([new PolicyEpochStamp("t-1", Orders, 2)]);
        var cached = await replica.GetCurrentEpochAsync(Orders);
        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeTrue();

        (await replica.ApplyDatabaseEpochsAsync([new PolicyEpochStamp("t-1", Orders, 2)])).ShouldBe(0, "an epoch that was already applied changes nothing");
        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeTrue();

        (await replica.ApplyDatabaseEpochsAsync([new PolicyEpochStamp("t-1", Orders, 3)])).ShouldBe(1);
        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeFalse();
    }

    [Fact]
    public async Task Database_epoch_is_applied_to_redis_once_across_replicas()
    {
        var redis = new FakeRedis();
        var first = Replica(redis);
        var second = Replica(redis);
        var key = $"autheris:epoch:{Orders.ToString().ToLowerInvariant()}";

        await first.ApplyDatabaseEpochsAsync([new PolicyEpochStamp("t-1", Orders, 5)]);
        var afterFirst = redis.Get(key);
        afterFirst.ShouldBeGreaterThan(0);

        await second.ApplyDatabaseEpochsAsync([new PolicyEpochStamp("t-1", Orders, 5)]);
        redis.Get(key).ShouldBe(afterFirst);

        // A recreated table (new row id) with the same epoch number is a new database epoch.
        await second.ApplyDatabaseEpochsAsync([new PolicyEpochStamp("t-2", Orders, 5)]);
        redis.Get(key).ShouldBeGreaterThan(afterFirst);
    }

    [Fact]
    public async Task Cached_decisions_are_not_confirmed_while_the_database_read_is_stale()
    {
        var redis = new FakeRedis();
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-13T10:00:00Z", CultureInfo.InvariantCulture));
        var store = new FakeEpochStore();
        var replica = Replica(redis, time);
        var reconciler = Reconciler(replica, store, time);
        var cached = await replica.GetCurrentEpochAsync(Orders);

        // Started (the guard is on) but never read successfully: fail closed.
        store.Fail = true;
        await reconciler.StartAsync(CancellationToken.None);
        await reconciler.StopAsync(CancellationToken.None);
        (await reconciler.ReconcileOnceAsync(CancellationToken.None)).ShouldBeFalse();
        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeFalse();
        (await replica.AreEpochsValidAsync([new EpochCheck(Orders, cached, false)]))[Orders].ShouldBeFalse();
        (await replica.TryGetAuthoritativeEpochsAsync([Orders])).ShouldBeNull();
        replica.InvalidationGeneration.ShouldBeNull();

        store.Fail = false;
        (await reconciler.ReconcileOnceAsync(CancellationToken.None)).ShouldBeTrue();
        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeTrue();

        // The database becomes unreadable: decisions stay confirmed up to three intervals, then fail closed.
        store.Fail = true;
        time.Advance(reconciler.MaxAge - TimeSpan.FromSeconds(1));
        (await reconciler.ReconcileOnceAsync(CancellationToken.None)).ShouldBeFalse();
        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeTrue();

        time.Advance(TimeSpan.FromSeconds(2));
        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeFalse();
    }

    [Fact]
    public async Task Database_epoch_applied_while_redis_is_down_keeps_the_table_failing_closed()
    {
        var redis = new FakeRedis();
        var replica = Replica(redis);
        var cached = await replica.GetCurrentEpochAsync(Orders);

        redis.Connected = false;
        await replica.ApplyDatabaseEpochsAsync([new PolicyEpochStamp("t-1", Orders, 4)]);
        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeFalse();

        var key = $"autheris:epoch:{Orders.ToString().ToLowerInvariant()}";
        var before = redis.Get(key);
        redis.Connected = true;
        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeFalse();
        redis.Get(key).ShouldBeGreaterThan(before, "the pending bump is written once Redis is back");
    }

    [Fact]
    public async Task AccessProfile_change_is_observed_by_other_replica_when_redis_bump_is_lost()
    {
        var tenant = new TenantId("tenant-ap");
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-13T10:00:00Z", CultureInfo.InvariantCulture));
        var repository = new InMemoryAccessProfileRepository();
        await repository.UpsertProfileAsync(new AccessProfile
        {
            ProfileId = "analysts",
            TenantId = tenant,
            Name = "Analysts",
            TargetTables = ["corp.public.orders"],
            Assignments = Autheris.Tests.TestAssign.Users("alice"),
            ValidTo = time.GetUtcNow().AddDays(30),
        });

        using var memory = new MemoryCache(new MemoryCacheOptions());
        using var reader = new AccessProfileCache(
            repository, new InMemoryClusterStateProvider(time), memory, Microsoft.Extensions.Options.Options.Create(Config()), timeProvider: time);
        var store = new FakeEpochStore();
        store.CommitTenant(tenant.Value, 4);
        var reconciler = Reconciler(Replica(new FakeRedis(), time), store, time, profiles: reader);
        (await reconciler.ReconcileOnceAsync(CancellationToken.None)).ShouldBeTrue();

        (await reader.GetProfilesAsync(tenant, "alice")).ShouldHaveSingleItem();

        // Another replica removes the assignment and bumps the tenant governance epoch in the same transaction, then dies before its
        // post-commit invalidation (no cluster epoch bump, no announcement).
        await repository.RemoveAssignmentAsync(tenant, "analysts", AccessProfileSubjectType.User, "alice");
        store.CommitTenant(tenant.Value, 5);
        time.Advance(TimeSpan.FromSeconds(6));
        (await reader.GetProfilesAsync(tenant, "alice")).ShouldHaveSingleItem("without the database read the stale profile is still served");

        time.Advance(reconciler.Interval);
        (await reconciler.ReconcileOnceAsync(CancellationToken.None)).ShouldBeTrue();
        (await reader.GetProfilesAsync(tenant, "alice")).ShouldBeEmpty();
    }

    [Fact]
    public async Task AccessProfile_owner_grant_change_is_observed_by_other_replica_when_redis_bump_is_lost()
    {
        var tenant = new TenantId("tenant-og");
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-13T10:00:00Z", CultureInfo.InvariantCulture));
        var repository = new InMemoryAccessProfileRepository();
        await repository.UpsertProfileAsync(new AccessProfile
        {
            ProfileId = "owners",
            TenantId = tenant,
            Name = "Owners",
            TargetTables = ["corp.public.orders"],
            Assignments = Autheris.Tests.TestAssign.Users("bob"),
            ValidTo = time.GetUtcNow().AddDays(30),
        });

        using var memory = new MemoryCache(new MemoryCacheOptions());
        using var profiles = new AccessProfileCache(
            repository, new InMemoryClusterStateProvider(time), memory, Microsoft.Extensions.Options.Options.Create(Config()), timeProvider: time);
        var redis = new FakeRedis();
        var replica = Replica(redis, time);
        var store = new FakeEpochStore();
        store.Commit("t-1", Orders, 2);
        store.CommitTenant(tenant.Value, 7);
        var reconciler = Reconciler(replica, store, time, profiles: profiles);
        (await reconciler.ReconcileOnceAsync(CancellationToken.None)).ShouldBeTrue();

        var cached = await replica.GetCurrentEpochAsync(Orders);
        (await profiles.GetProfilesAsync(tenant, "bob")).ShouldHaveSingleItem();
        var generation = replica.InvalidationGeneration;

        // An owner grant revocation commits the table epoch and the tenant governance epoch in one transaction; the writer dies before
        // its post-commit invalidation.
        await repository.RemoveAssignmentAsync(tenant, "owners", AccessProfileSubjectType.User, "bob");
        store.Commit("t-1", Orders, 3);
        store.CommitTenant(tenant.Value, 8);
        time.Advance(reconciler.Interval);
        (await reconciler.ReconcileOnceAsync(CancellationToken.None)).ShouldBeTrue();

        (await replica.IsEpochValidAsync(Orders, cached)).ShouldBeFalse();
        (await profiles.GetProfilesAsync(tenant, "bob")).ShouldBeEmpty();
        generation.ShouldNotBeNull();
        var invalidated = replica.GetInvalidatedSince(generation.Value);
        (invalidated is null || invalidated.Contains(PolicyInvalidationLog.AllTables)).ShouldBeTrue("a tenant-wide change invalidates every table in the log");
    }

    [Theory]
    [InlineData(false, "ON CONFLICT (tenant_id)")]
    [InlineData(true, "MERGE GOVERNANCE_EPOCHS")]
    public async Task Owner_grant_epoch_bump_runs_inside_the_write_transaction(bool sqlServer, string expected)
    {
        using var conn = new Autheris.Tests.Unit.Sql.Policy.RecordingDbConnection();
        using var tx = conn.BeginTransaction();

        await PolicyEpochStore.BumpTenantEpochAfterAsync(Task.CompletedTask, tx, sqlServer, "tenant-a", CancellationToken.None);

        var command = conn.Commands.ShouldHaveSingleItem();
        command.InTransaction.ShouldBeTrue();
        command.Text.ShouldContain(expected);
        command.Parameters.ShouldContain(p => p.Name == "@tenantId" && Equals(p.Value, "tenant-a"));
    }

    [Fact]
    public async Task First_read_after_start_covers_the_startup_lookback_and_later_reads_overlap()
    {
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-13T10:00:00Z", CultureInfo.InvariantCulture));
        var store = new FakeEpochStore();
        var reconciler = Reconciler(Replica(new FakeRedis(), time), store, time);

        await reconciler.ReconcileOnceAsync(CancellationToken.None);
        store.LastSince.ShouldBe(time.GetUtcNow() - PolicyEpochDatabaseReconciler.StartupLookback - PolicyEpochDatabaseReconciler.ReadOverlap);

        var previousRead = time.GetUtcNow();
        time.Advance(reconciler.Interval);
        await reconciler.ReconcileOnceAsync(CancellationToken.None);
        store.LastSince.ShouldBe(previousRead - PolicyEpochDatabaseReconciler.ReadOverlap);
    }

    private sealed class FakeEpochStore : IPolicyEpochChangeReader
    {
        private readonly ConcurrentDictionary<string, PolicyEpochStamp> _rows = new(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<string, TenantEpochStamp> _tenants = new(StringComparer.Ordinal);

        public bool Fail { get; set; }

        public DateTimeOffset? LastSince { get; private set; }

        public void Commit(string tableId, TableIdentifier table, long epoch) => _rows[tableId] = new PolicyEpochStamp(tableId, table, epoch);

        public void CommitTenant(string tenantId, long epoch) => _tenants[tenantId] = new TenantEpochStamp(tenantId, epoch);

        public Task<PolicyEpochChanges> GetChangesSinceAsync(DateTimeOffset since, CancellationToken ct = default)
        {
            LastSince = since;
            if (Fail)
            {
                return Task.FromException<PolicyEpochChanges>(new TimeoutException("governance database unavailable"));
            }

            return Task.FromResult(new PolicyEpochChanges([.. _rows.Values], [.. _tenants.Values]));
        }
    }

    private sealed class NotSensitive : ITableSensitivityLookup
    {
        public ValueTask<bool> HasSensitiveDataAsync(TableIdentifier table, CancellationToken ct = default) => ValueTask.FromResult(false);
    }

    /// <summary>Dictionary-backed Redis double: string GET/SET/INCR and the epoch rollback script.</summary>
    private sealed class FakeRedis
    {
        private readonly ConcurrentDictionary<string, RedisValue> _values = new(StringComparer.Ordinal);

        public FakeRedis()
        {
            var db = DispatchProxy.Create<IDatabase, DbProxy>();
            ((DbProxy)(object)db).Redis = this;
            var mux = DispatchProxy.Create<IConnectionMultiplexer, MuxProxy>();
            ((MuxProxy)(object)mux).Redis = this;
            ((MuxProxy)(object)mux).Db = db;
            Multiplexer = mux;
        }

        public IConnectionMultiplexer Multiplexer { get; }

        public bool Connected { get; set; } = true;

        public long Get(string key) => _values.TryGetValue(key, out var v) && long.TryParse(v.ToString(), out var n) ? n : 0;

        private void EnsureConnected()
        {
            if (!Connected)
            {
                throw new RedisConnectionException(ConnectionFailureType.SocketFailure, CommandFlags.None, "simulated Redis outage", innerException: null, CommandStatus.Unknown);
            }
        }

        private Task<RedisValue> GetAsync(RedisKey key)
        {
            EnsureConnected();
            return Task.FromResult(_values.TryGetValue(key.ToString(), out var v) ? v : RedisValue.Null);
        }

        private Task<bool> SetAsync(RedisKey key, RedisValue value)
        {
            EnsureConnected();
            _values[key.ToString()] = value;
            return Task.FromResult(true);
        }

        private Task<long> IncrementAsync(RedisKey key, long delta)
        {
            EnsureConnected();
            var next = Get(key.ToString()) + delta;
            _values[key.ToString()] = next;
            return Task.FromResult(next);
        }

        // The epoch rollback script: never below ARGV[1].
        private Task<RedisResult> LiftAsync(RedisKey[] keys, RedisValue[] values)
        {
            EnsureConnected();
            var key = keys[0].ToString();
            var min = long.Parse(values[0].ToString(), CultureInfo.InvariantCulture);
            var current = Get(key);
            var next = current <= 0 ? Math.Max(1, min) : Math.Max(current, min);
            _values[key] = next;
            return Task.FromResult(RedisResult.Create((RedisValue)next));
        }

#pragma warning disable CA1852 // DispatchProxy generates a subclass at runtime, so the type cannot be sealed.
        public class MuxProxy : DispatchProxy
        {
            public FakeRedis Redis { get; set; } = null!;
            public IDatabase Db { get; set; } = null!;

            protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod?.Name switch
            {
                null => null,
                "get_" + nameof(IConnectionMultiplexer.IsConnected) => Redis.Connected,
                nameof(IConnectionMultiplexer.GetDatabase) => Db,
                _ => Default(targetMethod.ReturnType),
            };
        }

        public class DbProxy : DispatchProxy
        {
            public FakeRedis Redis { get; set; } = null!;

            protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod?.Name switch
            {
                null => null,
                nameof(IDatabase.StringGetAsync) when args is [RedisKey k, ..] => Redis.GetAsync(k),
                nameof(IDatabase.StringSetAsync) when args is [RedisKey k, RedisValue v, ..] => Redis.SetAsync(k, v),
                nameof(IDatabase.StringIncrementAsync) when args is [RedisKey k, long d, ..] => Redis.IncrementAsync(k, d),
                nameof(IDatabase.ScriptEvaluateAsync) when args is [string, RedisKey[] keys, RedisValue[] values, ..] => Redis.LiftAsync(keys, values),
                _ => throw new NotSupportedException($"FakeRedis does not implement {targetMethod.Name}."),
            };
        }
#pragma warning restore CA1852

        private static object? Default(Type returnType)
        {
            if (returnType == typeof(void))
            {
                return null;
            }

            if (returnType == typeof(Task))
            {
                return Task.CompletedTask;
            }

            return returnType.IsValueType ? Activator.CreateInstance(returnType) : null;
        }
    }
}
