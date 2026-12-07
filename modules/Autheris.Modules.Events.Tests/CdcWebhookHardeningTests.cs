namespace Autheris.Modules.Events.Tests;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Hosting;
using Autheris.Application.Audit;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Events.Services;
using Autheris.Application.Identity;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Streaming.Services;
using Autheris.Application.Webhooks;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Security;
using Autheris.Domain.Security;
using Autheris.Modules.Abstractions;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class CdcWebhookHardeningTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");
    private static readonly string ValidSecret = new('s', 40);

    private static CdcWebhookDeliveryService CreateService(
        ICloudEventSubscriptionStore store,
        IStreamRlsPolicyEnforcer enforcer,
        FakeOutbox outbox,
        FakeTimeProvider time,
        IIdentityStoreRepository? identityStore = null,
        CdcWebhooksOptions? options = null)
    {
        var services = new ServiceCollection();
        services.AddScoped(_ => enforcer);
        // No protection or metadata source: nothing is a step-up table.
        services.AddScoped<Autheris.Application.Security.IHitLStepUpEnforcer>(_ => new Autheris.Application.Security.HitLStepUpEnforcer());
        if (identityStore is not null)
        {
            services.AddScoped(_ => identityStore);
        }

        var provider = services.BuildServiceProvider();
        return new CdcWebhookDeliveryService(
            new FakeChannel(),
            store,
            provider.GetRequiredService<IServiceScopeFactory>(),
            new CloudEventTransformer(),
            outbox,
            AuditWriterTestServices.Over(NullAuditLogRepository.Instance),
            new StaticOptionsMonitor<CdcWebhooksOptions>(options ?? new CdcWebhooksOptions { Enabled = true, SubscriptionCacheSeconds = 5 }),
            Options.Create(new GatewayOptions()),
            time,
            NullLogger<CdcWebhookDeliveryService>.Instance);
    }

    private static CdcEvent OrderEvent(string tenant = "tenant-a", string id = "evt-1") =>
        new(id, Orders, CdcOperation.Insert, tenant, null,
            new Dictionary<string, object?> { ["id"] = 1, ["total"] = 42 }, Now);

    private static CloudEventWebhookSubscription Subscription(
        string id,
        string tenant = "tenant-a",
        string creatorSid = "S-1-5-21-1-2-3-1001",
        IReadOnlyList<string>? snapshotGroups = null) =>
        new(id, tenant, $"https://example.test/{id}", "*", [], "enc:v1:x",
            CreatedBySid: creatorSid,
            CreatedByGroupSids: snapshotGroups ?? ["S-1-5-21-1-2-3-9001"],
            CreatedByRoles: ["Analyst"],
            CreatedAt: Now);

    [Fact]
    public async Task ProcessEvent_WhenOneSubscriptionThrows_ContinuesDeliveringRemainingSubscriptions()
    {
        var store = new InMemoryCloudEventSubscriptionStore();
        await store.RegisterSubscriptionAsync(Subscription("sub-bad"));
        await store.RegisterSubscriptionAsync(Subscription("sub-good"));

        var call = 0;
        var enforcer = new SelectiveEnforcer
        {
            OnEvaluate = (evt, _) =>
            {
                if (++call == 1)
                {
                    throw new InvalidOperationException("transient evaluator fault");
                }

                return ValueTask.FromResult(new StreamSecurityDecision(true, evt.After));
            }
        };

        var drops = new ConcurrentBag<string?>();
        using var meter = new MeterListener();
        meter.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter == GatewayDiagnostics.Meter && instrument.Name == "autheris_cdc_webhook_dropped_total")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meter.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "reason")
                {
                    drops.Add(tag.Value?.ToString());
                }
            }
        });
        meter.Start();

        var outbox = new FakeOutbox();
        var service = CreateService(store, enforcer, outbox, new FakeTimeProvider(Now));

        await service.ProcessEventAsync(OrderEvent(), CancellationToken.None);

        outbox.Rows.Count.ShouldBe(1);
        call.ShouldBe(2);
        drops.ShouldContain("subscription_error");
    }

    [Fact]
    public async Task ProcessEvent_WhenCancelled_PropagatesOperationCanceledAndStopsFanOut()
    {
        var store = new InMemoryCloudEventSubscriptionStore();
        await store.RegisterSubscriptionAsync(Subscription("sub-1"));
        await store.RegisterSubscriptionAsync(Subscription("sub-2"));

        using var cts = new CancellationTokenSource();
        var calls = 0;
        var enforcer = new SelectiveEnforcer
        {
            OnEvaluate = (_, _) =>
            {
                calls++;
                cts.Cancel();
                throw new OperationCanceledException(cts.Token);
            }
        };

        var outbox = new FakeOutbox();
        var service = CreateService(store, enforcer, outbox, new FakeTimeProvider(Now));

        await Should.ThrowAsync<OperationCanceledException>(() => service.ProcessEventAsync(OrderEvent(), cts.Token));
        calls.ShouldBe(1);
        outbox.Rows.ShouldBeEmpty();
    }

    [Fact]
    public async Task ProcessEvent_WhenIdentityStorePresentAndCreatorUnknown_DropsFailClosedAsSubjectUnknown()
    {
        var store = new InMemoryCloudEventSubscriptionStore();
        await store.RegisterSubscriptionAsync(Subscription("sub-unknown", creatorSid: "S-1-5-21-1-2-3-9999"));

        var identityStore = new FakeIdentityStore(); // empty store -> user absent across all realms
        var enforcer = new SelectiveEnforcer();
        var outbox = new FakeOutbox();

        var drops = new ConcurrentBag<string?>();
        using var meter = new MeterListener();
        meter.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter == GatewayDiagnostics.Meter && instrument.Name == "autheris_cdc_webhook_dropped_total")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meter.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "reason")
                {
                    drops.Add(tag.Value?.ToString());
                }
            }
        });
        meter.Start();

        var service = CreateService(store, enforcer, outbox, new FakeTimeProvider(Now), identityStore);

        await service.ProcessEventAsync(OrderEvent(), CancellationToken.None);

        outbox.Rows.ShouldBeEmpty();
        enforcer.Principals.ShouldBeEmpty();
        drops.ShouldContain("subject_unknown");
    }

    [Fact]
    public async Task ProcessEvent_ReResolvesCreatorLiveGroupsOnTtlExpiryAndRespectsCacheWithinTtl()
    {
        const string creatorSid = "S-1-5-21-1-2-3-1001";
        const string liveGroupSid = "S-1-5-21-1-2-3-5001";
        const string staleSnapshotSid = "S-1-5-21-1-2-3-9001";

        var time = new FakeTimeProvider(Now);
        var store = new InMemoryCloudEventSubscriptionStore();
        await store.RegisterSubscriptionAsync(Subscription("sub-live", creatorSid: creatorSid, snapshotGroups: [staleSnapshotSid]));

        var identityStore = new FakeIdentityStore();
        identityStore.SetUser(
            "tenant-a",
            "default",
            new ScimUser("user-1", null, "alice", "Alice", "alice@example.test", true, null, Now, Now, ObjectSid: creatorSid),
            new HashSet<string>(StringComparer.Ordinal) { liveGroupSid });

        var enforcer = new SelectiveEnforcer
        {
            OnEvaluate = (evt, principal) =>
            {
                var groups = principal.GetGroupSids().Select(g => g.Value).ToArray();
                return groups.Contains(liveGroupSid, StringComparer.Ordinal)
                    ? ValueTask.FromResult(new StreamSecurityDecision(true, evt.After))
                    : ValueTask.FromResult(StreamSecurityDecision.Denied("group_removed"));
            }
        };

        var outbox = new FakeOutbox();
        var service = CreateService(
            store,
            enforcer,
            outbox,
            time,
            identityStore,
            new CdcWebhooksOptions { Enabled = true, SubscriptionCacheSeconds = 5, CreatorGroupCacheSeconds = 30 });

        await service.ProcessEventAsync(OrderEvent(id: "evt-1"), CancellationToken.None);
        outbox.Rows.Count.ShouldBe(1);
        identityStore.EffectiveGroupCalls.ShouldBe(1);
        enforcer.Principals[0].GetGroupSids().Select(g => g.Value).ShouldNotContain(staleSnapshotSid);

        // Revoke group membership, advance 10s (< 30s TTL): cache serves live group from initial resolution.
        identityStore.SetGroups("tenant-a", "default", "user-1", new HashSet<string>(StringComparer.Ordinal));
        time.Advance(TimeSpan.FromSeconds(10));
        await service.ProcessEventAsync(OrderEvent(id: "evt-2"), CancellationToken.None);
        identityStore.EffectiveGroupCalls.ShouldBe(1);
        outbox.Rows.Count.ShouldBe(2);

        // Advance past 30s TTL: live group store is queried again and empty group list triggers denial.
        time.Advance(TimeSpan.FromSeconds(25));
        await service.ProcessEventAsync(OrderEvent(id: "evt-3"), CancellationToken.None);
        identityStore.EffectiveGroupCalls.ShouldBe(2);
        outbox.Rows.Count.ShouldBe(2);
    }

    [Theory]
    [InlineData("https://10.20.1.50/hook", true)]
    [InlineData("https://10.99.1.50/hook", false)]
    public async Task CreateSubscription_RespectsWebhooksEgressAllowlistInProduction(string targetUrl, bool shouldSucceed)
    {
        var store = new InMemoryCloudEventSubscriptionStore();
        var services = new ServiceCollection();
        services.AddSingleton<IModuleRequestContext, ModuleRequestContext>();
        services.AddLogging();
        services.AddSingleton<IOptions<CdcWebhooksOptions>>(Options.Create(new CdcWebhooksOptions { Enabled = true }));
        services.AddSingleton<IOptions<GatewayOptions>>(Options.Create(new GatewayOptions
        {
            Egress = new OutboundEgressOptions
            {
                TrustedInternalNetworks = ["10.20.0.0/16"],
                TrustedIntegrations = ["Webhooks"]
            }
        }));
        services.AddSingleton<ICloudEventSubscriptionStore>(store);
        services.AddSingleton<IHostEnvironment>(new TestHostEnvironment("Production"));
        services.AddSingleton<IRestrictedScopePolicy>(RestrictedScopePolicy.Default);
        services.AddSingleton<IWebhookSecretProtector>(new FakeProtector());

        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-1-2-3-1000"),
            TenantId = new TenantId("tenant-a"),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string> { "GovernanceAdmin" },
            AuthenticationScheme = "Test"
        };
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.Name, "admin"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-1000"),
            new Claim("tenant", "tenant-a"),
            new Claim(ClaimTypes.Role, "GovernanceAdmin"),
            GroupResolutionClaims.CreateMarker(),
            GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)
        ], "Test"));

        var request = new CloudEventWebhookSubscription("client-id", "tenant-a", targetUrl, "public.orders", [], ValidSecret);
        var result = await StreamingCdcEndpoints.CreateSubscriptionAsync(context, request);

        if (shouldSucceed)
        {
            var created = result.ShouldBeOfType<Created<CdcSubscriptionView>>();
            created.Value!.TargetUrl.ShouldBe(targetUrl);
            (await store.ListSubscriptionsAsync("tenant-a")).Count.ShouldBe(1);
        }
        else
        {
            var problem = result.ShouldBeOfType<ProblemHttpResult>();
            problem.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
            problem.ProblemDetails.Extensions["code"].ShouldBe("CDC_TARGET_URL_NOT_ALLOWED");
            (await store.ListSubscriptionsAsync("tenant-a")).ShouldBeEmpty();
        }
    }

    private sealed class FakeOutbox : IWebhookOutbox
    {
        public ConcurrentQueue<WebhookOutboxMessage> Rows { get; } = new();

        public Task<bool> EnqueueAsync(WebhookOutboxMessage message, CancellationToken ct = default)
        {
            Rows.Enqueue(message);
            return Task.FromResult(true);
        }

        public Task<IReadOnlyList<WebhookOutboxMessage>> ClaimBatchAsync(int limit, DateTimeOffset now, TimeSpan lease, string leaseOwner, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> CompleteAsync(string id, string leaseOwner, int statusCode, DateTimeOffset now, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RescheduleAsync(string id, string leaseOwner, DateTimeOffset nextAttemptAt, int? statusCode, string errorCode, DateTimeOffset now, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeadLetterAsync(string id, string leaseOwner, int? statusCode, string errorCode, DateTimeOffset now, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<int> DeferSubscriptionAsync(WebhookSubscriptionSource source, string subscriptionId, DateTimeOffset until, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<WebhookDeadLetter>> ListDeadLettersAsync(WebhookOwnerScope scope, int limit, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<long> CountPendingAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<int> PurgeAsync(DateTimeOffset deliveredBefore, DateTimeOffset deadBefore, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class FakeChannel : ICdcEventChannel
    {
        public ValueTask PublishAsync(CdcEvent cdcEvent, CancellationToken ct = default) => ValueTask.CompletedTask;

        public async IAsyncEnumerable<CdcEvent> SubscribeAsync(string topic, [EnumeratorCancellation] CancellationToken ct = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }

    private sealed class SelectiveEnforcer : IStreamRlsPolicyEnforcer
    {
        public Func<CdcEvent, ClaimsPrincipal, ValueTask<StreamSecurityDecision>> OnEvaluate { get; init; } =
            (evt, _) => ValueTask.FromResult(new StreamSecurityDecision(true, evt.After ?? evt.Before));

        public List<ClaimsPrincipal> Principals { get; } = [];

        public ValueTask<StreamSecurityDecision> EvaluateAndMaskAsync(CdcEvent cdcEvent, ClaimsPrincipal subscriber, CancellationToken ct = default)
        {
            Principals.Add(subscriber);
            return OnEvaluate(cdcEvent, subscriber);
        }
    }

    private sealed class FakeProtector : IWebhookSecretProtector
    {
        public bool IsAvailable => true;
        public string Protect(string tenantId, string subscriptionId, string secret) => "enc:v1:" + secret.Length;
        public string Unprotect(string tenantId, string subscriptionId, string protectedValue) => protectedValue;
    }

    private sealed class FakeIdentityStore : IIdentityStoreRepository
    {
        private readonly Dictionary<(string Tenant, string Realm, string UserKey), ScimUser> _users = new();
        private readonly Dictionary<(string Tenant, string Realm, string UserKey), IReadOnlySet<string>> _groups = new();

        public int EffectiveGroupCalls { get; private set; }

        public void SetUser(string tenant, string realm, ScimUser user, IReadOnlySet<string>? groupSids = null)
        {
            var key = (tenant, realm, user.UserKey);
            _users[key] = user;
            if (groupSids is not null)
            {
                _groups[key] = groupSids;
            }
        }

        public void SetGroups(string tenant, string realm, string userKey, IReadOnlySet<string> groupSids) =>
            _groups[(tenant, realm, userKey)] = groupSids;

        public Task<ScimUser?> GetUserAsync(TenantId tenantId, string realmId, string userKey, CancellationToken ct = default)
        {
            _users.TryGetValue((tenantId.Value, realmId, userKey), out var user);
            return Task.FromResult<ScimUser?>(user);
        }

        public Task<ScimUser?> GetUserByObjectSidAsync(TenantId tenantId, string realmId, string objectSid, CancellationToken ct = default)
        {
            var match = _users.FirstOrDefault(kv =>
                string.Equals(kv.Key.Tenant, tenantId.Value, StringComparison.Ordinal) &&
                string.Equals(kv.Key.Realm, realmId, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(kv.Value.ResolvedObjectSid, objectSid, StringComparison.Ordinal));
            return Task.FromResult<ScimUser?>(match.Value);
        }

        public Task<EffectiveScimGroupsResult> GetEffectiveGroupSidsForUserAsync(TenantId tenantId, string realmId, string userKey, int maxDepth = 32, CancellationToken ct = default)
        {
            EffectiveGroupCalls++;
            var sids = _groups.TryGetValue((tenantId.Value, realmId, userKey), out var found)
                ? found
                : new HashSet<string>(StringComparer.Ordinal);
            return Task.FromResult(new EffectiveScimGroupsResult(sids, MaxDepthExceeded: false));
        }

        public Task<bool> IsSubjectLockedAsync(TenantId tenantId, string realmId, string userKey, CancellationToken ct = default) => Task.FromResult(false);

        // Unused store surface for this test fixture.
        public Task<ScimUser?> GetUserByExternalIdAsync(TenantId tenantId, string realmId, string externalId, CancellationToken ct = default) => Task.FromResult<ScimUser?>(null);
        public Task<ScimUser?> GetUserByUserNameAsync(TenantId tenantId, string realmId, string userName, CancellationToken ct = default) => Task.FromResult<ScimUser?>(null);
        public Task<ScimUser?> GetUserByImmutableIdAsync(TenantId tenantId, string realmId, string onPremisesImmutableId, CancellationToken ct = default) => Task.FromResult<ScimUser?>(null);
        public Task<ScimUser?> GetUserByEntraObjectIdAsync(TenantId tenantId, string realmId, string entraObjectId, CancellationToken ct = default) => Task.FromResult<ScimUser?>(null);
        public Task<ScimUser?> GetUserByUpnAsync(TenantId tenantId, string realmId, string userPrincipalName, CancellationToken ct = default) => Task.FromResult<ScimUser?>(null);
        public Task<IReadOnlyList<ScimUser>> GetUsersByEntraObjectIdOrExternalIdAsync(TenantId tenantId, string realmId, string identifier, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ScimUser>>([]);
        public Task<IReadOnlyList<ScimUser>> GetUsersByUpnOrUserNameAsync(TenantId tenantId, string realmId, string userPrincipalName, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ScimUser>>([]);
        public Task UpsertUserAsync(ScimUser user, TenantId tenantId, string realmId, CancellationToken ct = default) => Task.CompletedTask;
        public Task CreateUserAsync(TenantId tenantId, string realmId, ScimUser user, CancellationToken ct = default) => Task.CompletedTask;
        public Task UpdateUserAsync(TenantId tenantId, string realmId, ScimUser user, CancellationToken ct = default) => Task.CompletedTask;
        public Task DeactivateUserAsync(TenantId tenantId, string realmId, string userKey, CancellationToken ct = default) => Task.CompletedTask;
        public Task DeleteUserAsync(TenantId tenantId, string realmId, string userKey, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ScimUser>> ListUsersAsync(TenantId tenantId, string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ScimUser>>([]);
        public Task<ScimGroup?> GetGroupAsync(TenantId tenantId, string realmId, string groupId, CancellationToken ct = default) => Task.FromResult<ScimGroup?>(null);
        public Task<ScimGroup?> GetGroupByExternalIdAsync(TenantId tenantId, string realmId, string externalId, CancellationToken ct = default) => Task.FromResult<ScimGroup?>(null);
        public Task<ScimGroup?> GetGroupByObjectSidAsync(TenantId tenantId, string realmId, string objectSid, CancellationToken ct = default) => Task.FromResult<ScimGroup?>(null);
        public Task UpsertGroupAsync(ScimGroup group, TenantId tenantId, string realmId, CancellationToken ct = default) => Task.CompletedTask;
        public Task CreateGroupAsync(TenantId tenantId, string realmId, ScimGroup group, CancellationToken ct = default) => Task.CompletedTask;
        public Task UpdateGroupAsync(TenantId tenantId, string realmId, ScimGroup group, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<string>> DeleteGroupAsync(TenantId tenantId, string realmId, string groupId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<string>>([]);
        public Task<IReadOnlyList<ScimGroup>> ListGroupsAsync(TenantId tenantId, string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ScimGroup>>([]);
        public Task AddGroupMemberAsync(TenantId tenantId, string realmId, string groupId, string userKey, CancellationToken ct = default) => Task.CompletedTask;
        public Task RemoveGroupMemberAsync(TenantId tenantId, string realmId, string groupId, string userKey, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<string>> GetGroupMembershipsForUserAsync(TenantId tenantId, string realmId, string userKey, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<string>>([]);
        public Task<IReadOnlyList<string>> GetGroupMembersAsync(TenantId tenantId, string realmId, string groupId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<string>>([]);
        public Task AddGroupNestingEdgeAsync(TenantId tenantId, string realmId, string parentGroupId, string childGroupId, CancellationToken ct = default) => Task.CompletedTask;
        public Task RemoveGroupNestingEdgeAsync(TenantId tenantId, string realmId, string parentGroupId, string childGroupId, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<string>> GetChildGroupIdsAsync(TenantId tenantId, string realmId, string parentGroupId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<string>>([]);
        public Task<IReadOnlyList<ScimGroupNestingEdge>> ListGroupNestingEdgesAsync(TenantId tenantId, string realmId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ScimGroupNestingEdge>>([]);
        public Task AddLockAsync(ScimLock lockEntry, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ScimLock>> GetLocksAsync(TenantId tenantId, string realmId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ScimLock>>([]);
        public Task<ScimLockWindow> CountLocksSinceAsync(TenantId tenantId, string realmId, IReadOnlyList<string> sources, DateTimeOffset sinceUtc, int cap, CancellationToken ct = default) => Task.FromResult(new ScimLockWindow(0, null));
        public Task RemoveLockAsync(TenantId tenantId, string realmId, string userKey, CancellationToken ct = default) => Task.CompletedTask;
        public Task<ScimRealmSyncState?> GetRealmSyncStateAsync(TenantId tenantId, string realmId, CancellationToken ct = default) => Task.FromResult<ScimRealmSyncState?>(null);
        public Task UpsertRealmSyncStateAsync(TenantId tenantId, string realmId, DateTimeOffset lastContactAt, DateTimeOffset? lastWriteAt, CancellationToken ct = default) => Task.CompletedTask;
        public Task<long> IncrementRealmDeprovisionEpochAsync(TenantId tenantId, string realmId, CancellationToken ct = default) => Task.FromResult(0L);
    }
}
