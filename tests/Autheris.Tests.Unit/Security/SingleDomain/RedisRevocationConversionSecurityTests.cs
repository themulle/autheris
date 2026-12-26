namespace Autheris.Tests.Unit.Security.SingleDomain;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Security;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using StackExchange.Redis;
using Xunit;

/// <summary>
/// A revocation written before the single-domain conversion under a tenant-scoped key (<c>TENANT:&lt;id&gt;|&lt;subject&gt;</c>) is converted at
/// startup into the non-admin key of the same subject with the same revocation time, so no revoked token becomes valid again.
/// Redis is an NSubstitute double backed by a dictionary; the writes of the conversion are replayed into that dictionary afterwards, so the
/// test does not depend on which <c>StringSetAsync</c> overload the production code binds to.
/// </summary>
[Trait("Category", "Security")]
public sealed class RedisRevocationConversionSecurityTests
{
    private const string FreshSubject = "S-1-5-21-1851-6-6-1001";
    private const string OlderSubject = "S-1-5-21-1851-6-6-1002";
    private const string ExpiredSubject = "S-1-5-21-1851-6-6-1003";

    [Fact]
    [Trait("Category", "Security")]
    public async Task RedisRevocation_LegacyTenantScopedKey_ConvertedAndStillRevokes()
    {
        var redis = new FakeRedis();
        var service = new RedisTokenRevocationService(
            redis.Multiplexer,
            Microsoft.Extensions.Options.Options.Create(new CachingOptions()),
            NullLogger<RedisTokenRevocationService>.Instance);

        var revokedAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        var olderRevocation = revokedAt.AddHours(-2);
        var remaining = TimeSpan.FromMinutes(50);

        // Fresh subject: only the legacy tenant-scoped key exists.
        redis.Set(LegacyKey(service, "CONTOSO", FreshSubject), revokedAt, remaining);

        // Older subject: a non-admin key with an older revocation time exists; the later legacy revocation must win.
        redis.Set(LegacyKey(service, "FABRIKAM", OlderSubject), revokedAt, remaining);
        redis.Set(service.BuildKey(TokenRevocationKeys.NonAdminScoped(OlderSubject)), olderRevocation, TimeSpan.FromMinutes(10));

        // Expired legacy key (no remaining TTL): nothing to convert.
        redis.Set(LegacyKey(service, "CONTOSO", ExpiredSubject), revokedAt, ttl: null);

        var converted = await service.ConvertLegacyTenantScopedKeysAsync();

        converted.ShouldBe(2);
        redis.ApplyRecordedWrites();

        // The legacy keys of converted subjects are gone and the non-admin keys carry the legacy revocation time.
        redis.Contains(LegacyKey(service, "CONTOSO", FreshSubject)).ShouldBeFalse();
        redis.Contains(LegacyKey(service, "FABRIKAM", OlderSubject)).ShouldBeFalse();
        redis.ValueOf(service.BuildKey(TokenRevocationKeys.NonAdminScoped(FreshSubject))).ShouldBe(ToMs(revokedAt));
        redis.ValueOf(service.BuildKey(TokenRevocationKeys.NonAdminScoped(OlderSubject))).ShouldBe(ToMs(revokedAt));
        foreach (var expiry in redis.RecordedExpiries)
        {
            expiry.ShouldBeGreaterThan(TimeSpan.Zero, "a converted revocation keeps an expiry");
            expiry.ShouldBeLessThanOrEqualTo(remaining);
        }

        // Tokens issued before the revocation stay revoked; a token issued afterwards is valid.
        (await service.IsRevokedAsync(Token(FreshSubject, revokedAt.AddMinutes(-10)))).ShouldBeTrue();
        (await service.IsRevokedAsync(Token(OlderSubject, revokedAt.AddMinutes(-10)))).ShouldBeTrue();
        (await service.IsRevokedAsync(Token(FreshSubject, revokedAt.AddMinutes(1)))).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RedisRevocation_LegacyConversion_IsIdempotent()
    {
        var redis = new FakeRedis();
        var service = new RedisTokenRevocationService(
            redis.Multiplexer,
            Microsoft.Extensions.Options.Options.Create(new CachingOptions()),
            NullLogger<RedisTokenRevocationService>.Instance);
        var revokedAt = DateTimeOffset.UtcNow.AddMinutes(-1);
        redis.Set(LegacyKey(service, "CONTOSO", FreshSubject), revokedAt, TimeSpan.FromMinutes(30));

        (await service.ConvertLegacyTenantScopedKeysAsync()).ShouldBe(1);
        redis.ApplyRecordedWrites();
        (await service.ConvertLegacyTenantScopedKeysAsync()).ShouldBe(0);

        (await service.IsRevokedAsync(Token(FreshSubject, revokedAt.AddMinutes(-1)))).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RedisRevocation_LegacyConversion_FailsWhenNoPrimaryIsConnected()
    {
        var redis = new FakeRedis();
        redis.Server.IsConnected.Returns(false);
        var service = new RedisTokenRevocationService(
            redis.Multiplexer,
            Microsoft.Extensions.Options.Options.Create(new CachingOptions()),
            NullLogger<RedisTokenRevocationService>.Instance);

        await Should.ThrowAsync<InvalidOperationException>(() => service.ConvertLegacyTenantScopedKeysAsync());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RedisRevocation_StartDuringAnOutage_ConvertsWithTheFirstCheckAfterIt()
    {
        var clock = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.UtcNow);
        var redis = new FakeRedis { Down = true };
        var service = new RedisTokenRevocationService(
            redis.Multiplexer,
            Microsoft.Extensions.Options.Options.Create(new CachingOptions()),
            NullLogger<RedisTokenRevocationService>.Instance,
            clock);
        var revokedAt = clock.GetUtcNow().AddMinutes(-5);
        redis.Set(LegacyKey(service, "CONTOSO", FreshSubject), revokedAt, TimeSpan.FromMinutes(30));

        await new TokenRevocationKeyConversionHostedService(service, NullLogger<TokenRevocationKeyConversionHostedService>.Instance).StartAsync(default);

        await Should.ThrowAsync<TokenRevocationUnavailableException>(async () => await service.IsRevokedAsync(Token(OlderSubject, revokedAt)));

        // Redis answers again, but one primary is still missing: the check knows that it does not know.
        redis.Down = false;
        redis.Server.IsConnected.Returns(false);
        clock.Advance(TimeSpan.FromSeconds(6));
        await Should.ThrowAsync<TokenRevocationUnavailableException>(async () => await service.IsRevokedAsync(Token(OlderSubject, revokedAt)));

        redis.Server.IsConnected.Returns(true);
        clock.Advance(TimeSpan.FromSeconds(6));
        (await service.IsRevokedAsync(Token(OlderSubject, revokedAt))).ShouldBeFalse();
        redis.ApplyRecordedWrites();
        (await service.IsRevokedAsync(Token(FreshSubject, revokedAt.AddMinutes(-1)))).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RedisRevocation_LegacyConversion_EndsAfterAScanWithoutLegacyKeys()
    {
        var redis = new FakeRedis();
        var service = new RedisTokenRevocationService(
            redis.Multiplexer,
            Microsoft.Extensions.Options.Options.Create(new CachingOptions()),
            NullLogger<RedisTokenRevocationService>.Instance);
        redis.Set(LegacyKey(service, "CONTOSO", FreshSubject), DateTimeOffset.UtcNow.AddMinutes(-1), TimeSpan.FromMinutes(30));

        (await service.ConvertLegacyTenantScopedKeysAsync()).ShouldBe(1);
        redis.ApplyRecordedWrites();
        redis.Contains(service.LegacyConversionDoneKey).ShouldBeFalse("a replica of the old version may still write such keys");

        (await service.ConvertLegacyTenantScopedKeysAsync()).ShouldBe(0);
        redis.ApplyRecordedWrites();
        redis.Contains(service.LegacyConversionDoneKey).ShouldBeTrue();
        redis.RecordedExpirations.ShouldContain((Expiration)RedisTokenRevocationService.ConversionMarkerLifetime, "a replica of the old version can write a key after the scan");

        redis.Server.IsConnected.Returns(false);
        (await service.ConvertLegacyTenantScopedKeysAsync()).ShouldBe(0, "a finished conversion needs no scan");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RedisRevocation_LegacyConversion_OfAClusterNeedsTheOwnersOfAllSlots()
    {
        var redis = new FakeRedis();
        redis.Server.ServerType.Returns(ServerType.Cluster); // a connected member that does not report the slot owners
        var service = new RedisTokenRevocationService(
            redis.Multiplexer,
            Microsoft.Extensions.Options.Options.Create(new CachingOptions()),
            NullLogger<RedisTokenRevocationService>.Instance);

        await Should.ThrowAsync<InvalidOperationException>(() => service.ConvertLegacyTenantScopedKeysAsync());
    }

    private static string LegacyKey(RedisTokenRevocationService service, string tenant, string subject) =>
        service.BuildKey(RedisTokenRevocationService.LegacyTenantScopedPrefix + tenant + "|" + TokenRevocationKeys.Normalize(subject));

    private static string ToMs(DateTimeOffset value) => value.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);

    private static ClaimsPrincipal Token(string subject, DateTimeOffset issuedAt) =>
        new(new ClaimsIdentity(
            [
                IdentityClaimIssuers.CreatePrimarySidClaim(subject),
                new Claim("iat", issuedAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)),
            ],
            "Bearer"));

    /// <summary>A single-node Redis double: reads come from the dictionary, writes are recorded and replayed on demand.</summary>
    private sealed class FakeRedis
    {
        private readonly Dictionary<string, (RedisValue Value, TimeSpan? Ttl)> _store = new(StringComparer.Ordinal);
        private readonly IDatabase _db = Substitute.For<IDatabase>();
        private int _replayed;

        public FakeRedis()
        {
            _db.StringGetAsync(Arg.Any<RedisKey>(), Arg.Any<CommandFlags>())
                .Returns(ci => Down
                    ? Task.FromException<RedisValue>(new RedisConnectionException(ConnectionFailureType.UnableToConnect, CommandFlags.None, "down", innerException: null, CommandStatus.Unknown))
                    : Task.FromResult(_store.TryGetValue(ci.ArgAt<RedisKey>(0).ToString(), out var entry) ? entry.Value : RedisValue.Null));
            _db.KeyTimeToLiveAsync(Arg.Any<RedisKey>(), Arg.Any<CommandFlags>())
                .Returns(ci => Task.FromResult<TimeSpan?>(_store.TryGetValue(ci.ArgAt<RedisKey>(0).ToString(), out var entry) ? entry.Ttl : null));

            var server = Server = Substitute.For<IServer>();
            server.IsConnected.Returns(true);
            server.IsReplica.Returns(false);
            server.KeysAsync(Arg.Any<int>(), Arg.Any<RedisValue>(), Arg.Any<int>(), Arg.Any<long>(), Arg.Any<int>(), Arg.Any<CommandFlags>())
                .Returns(ci => Scan(ci.ArgAt<RedisValue>(1).ToString()));

            Multiplexer = Substitute.For<IConnectionMultiplexer>();
            Multiplexer.GetDatabase(Arg.Any<int>(), Arg.Any<object?>()).Returns(_db);
            Multiplexer.GetEndPoints(Arg.Any<bool>()).Returns(new EndPoint[] { new DnsEndPoint("redis", 6379) });
            Multiplexer.GetServer(Arg.Any<EndPoint>(), Arg.Any<object?>()).Returns(server);
        }

        public IServer Server { get; }

        public bool Down { get; set; }

        public IConnectionMultiplexer Multiplexer { get; }

        public List<TimeSpan> RecordedExpiries { get; } = [];

        public List<Expiration> RecordedExpirations { get; } = [];

        public void Set(string key, DateTimeOffset revokedAt, TimeSpan? ttl) =>
            _store[key] = (ToMs(revokedAt), ttl);

        public bool Contains(string key) => _store.ContainsKey(key);

        public string? ValueOf(string key) => _store.TryGetValue(key, out var entry) ? entry.Value.ToString() : null;

        /// <summary>Applies the StringSetAsync / KeyDeleteAsync calls received since the last replay, in call order.</summary>
        public void ApplyRecordedWrites()
        {
            var calls = _db.ReceivedCalls().ToList();
            foreach (var call in calls.Skip(_replayed))
            {
                var name = call.GetMethodInfo().Name;
                var args = call.GetArguments();
                if (name == nameof(IDatabaseAsync.StringSetAsync) && args.Length >= 2 && args[0] is RedisKey setKey && args[1] is RedisValue value)
                {
                    if (args.Length >= 3 && args[2] is Expiration expiration)
                    {
                        RecordedExpirations.Add(expiration);
                    }

                    TimeSpan? ttl = args.Length >= 3 && args[2] is TimeSpan expiry ? expiry : null;
                    if (ttl is { } recorded)
                    {
                        RecordedExpiries.Add(recorded);
                    }

                    _store[setKey.ToString()] = (value, ttl);
                }
                else if (name == nameof(IDatabaseAsync.KeyDeleteAsync) && args.Length >= 1 && args[0] is RedisKey deleteKey)
                {
                    _store.Remove(deleteKey.ToString());
                }
            }

            _replayed = calls.Count;
        }

        private async IAsyncEnumerable<RedisKey> Scan(string pattern)
        {
            var prefix = pattern.TrimEnd('*');
            var keys = _store.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToList();
            foreach (var key in keys)
            {
                await Task.Yield();
                yield return (RedisKey)key;
            }
        }
    }
}
