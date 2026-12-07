namespace Autheris.Modules.Events.Tests;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Events.Services;
using Autheris.Application.Identity;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Streaming.Services;
using Autheris.Application.Webhooks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class CdcCreatorLiveRoleAndCacheTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");

    private static CdcEvent OrderEvent(string id = "evt-1") =>
        new(id, Orders, CdcOperation.Insert, "tenant-a", null,
            new Dictionary<string, object?> { ["id"] = 1, ["total"] = 42 }, Now);

    private static CloudEventWebhookSubscription Subscription(string creatorSid, params string[] snapshotRoles) =>
        new("sub-1", "tenant-a", "https://example.test/hook", "*", [], "enc:v1:secret",
            CreatedBySid: creatorSid,
            CreatedByGroupSids: ["S-1-5-21-1-2-3-5001"],
            CreatedByRoles: snapshotRoles,
            CreatedAt: Now);

    private static CdcWebhookDeliveryService CreateService(
        ICloudEventSubscriptionStore store,
        IStreamRlsPolicyEnforcer enforcer,
        RecordingOutbox outbox,
        FakeTimeProvider time,
        IIdentityStoreRepository identityStore,
        IRoleResolver? roleResolver = null,
        CdcWebhooksOptions? options = null,
        bool realmConfigured = true)
    {
        var services = new ServiceCollection();
        if (realmConfigured)
        {
            var registry = new IdentityRealmRegistry();
            registry.RegisterRealm(new IdentityRealm(
                "default",
                IdentityRealmKind.EntraWorkforce,
                TenantBindingSpecification.Fixed(new TenantId("tenant-a")),
                issuers: ["https://sts.example.test/"]));
            services.AddSingleton<IIdentityRealmRegistry>(registry);
        }

        services.AddScoped(_ => enforcer);
        services.AddScoped(_ => identityStore);
        // No protection or metadata source: nothing is a step-up table.
        services.AddScoped<Autheris.Application.Security.IHitLStepUpEnforcer>(_ => new Autheris.Application.Security.HitLStepUpEnforcer());
        if (roleResolver is not null)
        {
            services.AddScoped(_ => roleResolver);
        }

        var provider = services.BuildServiceProvider();
        return new CdcWebhookDeliveryService(
            new EmptyChannel(),
            store,
            provider.GetRequiredService<IServiceScopeFactory>(),
            new CloudEventTransformer(),
            outbox,
            AuditWriterTestServices.Over(NullAuditLogRepository.Instance),
            new StaticOptionsMonitor<CdcWebhooksOptions>(options ?? new CdcWebhooksOptions
            {
                Enabled = true,
                SubscriptionCacheSeconds = 5,
                CreatorGroupCacheSeconds = 30
            }),
            Options.Create(new GatewayOptions()),
            time,
            NullLogger<CdcWebhookDeliveryService>.Instance);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProcessEvent_WhenCreatorLosesRoleInLiveResolver_DeniesDeliveryEvenWhenSnapshotStillHasRole()
    {
        const string creatorSid = "S-1-5-21-1-2-3-1001";
        var time = new FakeTimeProvider(Now);
        var store = new InMemoryCloudEventSubscriptionStore();
        await store.RegisterSubscriptionAsync(Subscription(creatorSid, "PrivilegedAnalyst"));

        var identityStore = new CountingIdentityStore();
        identityStore.SetUser(
            "tenant-a",
            "default",
            new ScimUser("user-1", null, "alice", "Alice", "alice@example.test", true, null, Now, Now, ObjectSid: creatorSid),
            new HashSet<string>(StringComparer.Ordinal) { "S-1-5-21-1-2-3-5001" });

        var roleResolver = new MutableRoleResolver(["PrivilegedAnalyst"]);
        var enforcer = new RoleAwareEnforcer("PrivilegedAnalyst");
        var outbox = new RecordingOutbox();
        var service = CreateService(store, enforcer, outbox, time, identityStore, roleResolver);

        // Creator holds PrivilegedAnalyst live -> delivered
        await service.ProcessEventAsync(OrderEvent("evt-1"), CancellationToken.None);
        outbox.Rows.Count.ShouldBe(1);

        // Creator loses PrivilegedAnalyst in live store; after TTL expires delivery is denied despite frozen snapshot role.
        roleResolver.Roles = [];
        time.Advance(TimeSpan.FromSeconds(35));

        await service.ProcessEventAsync(OrderEvent("evt-2"), CancellationToken.None);
        outbox.Rows.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProcessEvent_DegradedRoleResolutionDropsDelivery_AndAbsentResolverYieldsZeroRoles()
    {
        const string creatorSid = "S-1-5-21-1-2-3-1002";
        var time = new FakeTimeProvider(Now);
        var store = new InMemoryCloudEventSubscriptionStore();
        await store.RegisterSubscriptionAsync(Subscription(creatorSid, "PrivilegedAnalyst"));

        var identityStore = new CountingIdentityStore();
        identityStore.SetUser(
            "tenant-a",
            "default",
            new ScimUser("user-2", null, "bob", "Bob", "bob@example.test", true, null, Now, Now, ObjectSid: creatorSid),
            new HashSet<string>(StringComparer.Ordinal) { "S-1-5-21-1-2-3-5001" });

        // 1. Degraded role resolution fails closed (drops delivery)
        var degradedResolver = new MutableRoleResolver(["PrivilegedAnalyst"]) { Degraded = true };
        var enforcer = new RoleAwareEnforcer("PrivilegedAnalyst");
        var outboxDegraded = new RecordingOutbox();
        var degradedService = CreateService(store, enforcer, outboxDegraded, time, identityStore, degradedResolver);

        await degradedService.ProcessEventAsync(OrderEvent("evt-degraded"), CancellationToken.None);
        outboxDegraded.Rows.ShouldBeEmpty();

        // 2. Absent role resolver never copies snapshot CreatedByRoles onto principal
        var outboxNoResolver = new RecordingOutbox();
        var noResolverService = CreateService(store, enforcer, outboxNoResolver, time, identityStore, roleResolver: null);
        await noResolverService.ProcessEventAsync(OrderEvent("evt-no-resolver"), CancellationToken.None);
        outboxNoResolver.Rows.ShouldBeEmpty();
        enforcer.ObservedPrincipals.ShouldContain(p => p.GetUserRoles().Count == 0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProcessEvent_CachesActiveLockedGroupsAndRolesWithinTtl_AndDoesNotCacheStoreErrors()
    {
        const string creatorSid = "S-1-5-21-1-2-3-1003";
        var time = new FakeTimeProvider(Now);
        var store = new InMemoryCloudEventSubscriptionStore();
        await store.RegisterSubscriptionAsync(Subscription(creatorSid, "PrivilegedAnalyst"));

        var identityStore = new CountingIdentityStore();
        identityStore.SetUser(
            "tenant-a",
            "default",
            new ScimUser("user-3", null, "carol", "Carol", "carol@example.test", true, null, Now, Now, ObjectSid: creatorSid),
            new HashSet<string>(StringComparer.Ordinal) { "S-1-5-21-1-2-3-5001" });

        var roleResolver = new MutableRoleResolver(["PrivilegedAnalyst"]) { ThrowNext = true };
        var enforcer = new RoleAwareEnforcer("PrivilegedAnalyst");
        var outbox = new RecordingOutbox();
        var service = CreateService(store, enforcer, outbox, time, identityStore, roleResolver);

        // Store/resolver error must fail closed AND must not poison the verdict cache.
        await service.ProcessEventAsync(OrderEvent("evt-err"), CancellationToken.None);
        outbox.Rows.ShouldBeEmpty();

        roleResolver.ThrowNext = false;
        await service.ProcessEventAsync(OrderEvent("evt-1"), CancellationToken.None);
        await service.ProcessEventAsync(OrderEvent("evt-2"), CancellationToken.None);
        await service.ProcessEventAsync(OrderEvent("evt-3"), CancellationToken.None);

        outbox.Rows.Count.ShouldBe(3);
        identityStore.LockCheckCalls.ShouldBe(4); // (creator SID + resolved user id) x (err attempt + initial cache fill)
        identityStore.UserLookupCalls.ShouldBe(2);
        identityStore.EffectiveGroupCalls.ShouldBe(2);
        roleResolver.ResolveCalls.ShouldBe(2);

        // After TTL expires, identity + roles are re-resolved.
        time.Advance(TimeSpan.FromSeconds(35));
        await service.ProcessEventAsync(OrderEvent("evt-4"), CancellationToken.None);

        outbox.Rows.Count.ShouldBe(4);
        identityStore.LockCheckCalls.ShouldBe(6);
        identityStore.UserLookupCalls.ShouldBe(3);
        identityStore.EffectiveGroupCalls.ShouldBe(3);
        roleResolver.ResolveCalls.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProcessEvent_WhenCreatorRealmIsNotConfigured_DeliversWithZeroRolesInsteadOfDropping()
    {
        // Mirrors a host without configured realms: the real resolver reports "unknown" for every identity, which must not
        // silence the webhook of an active creator; the snapshot roles are still never carried over.
        const string creatorSid = "S-1-5-21-1-2-3-1004";
        var time = new FakeTimeProvider(Now);
        var store = new InMemoryCloudEventSubscriptionStore();
        await store.RegisterSubscriptionAsync(Subscription(creatorSid, "PrivilegedAnalyst"));
        var identityStore = new CountingIdentityStore();
        identityStore.SetUser(
            "tenant-a",
            "default",
            new ScimUser("user-4", null, "dave", "Dave", "dave@example.test", true, null, Now, Now, ObjectSid: creatorSid),
            new HashSet<string>(StringComparer.Ordinal) { "S-1-5-21-1-2-3-5001" });
        var degradedResolver = new MutableRoleResolver(["PrivilegedAnalyst"]) { Degraded = true };
        var enforcer = new RoleAwareEnforcer("PrivilegedAnalyst");
        var outbox = new RecordingOutbox();
        var service = CreateService(store, enforcer, outbox, time, identityStore, degradedResolver, realmConfigured: false);

        await service.ProcessEventAsync(OrderEvent("evt-no-realm"), CancellationToken.None);

        degradedResolver.ResolveCalls.ShouldBe(0);
        enforcer.ObservedPrincipals.ShouldContain(p => p.GetUserRoles().Count == 0);
        outbox.Rows.ShouldBeEmpty(); // the enforcer denies the role-gated payload: least privilege, not the snapshot role

        var openEnforcer = new RoleAwareEnforcer(requiredRole: string.Empty);
        var openOutbox = new RecordingOutbox();
        var openService = CreateService(store, openEnforcer, openOutbox, time, identityStore, degradedResolver, realmConfigured: false);
        await openService.ProcessEventAsync(OrderEvent("evt-no-realm-open"), CancellationToken.None);
        openOutbox.Rows.Count.ShouldBe(1);
    }

    private sealed class RoleAwareEnforcer(string requiredRole) : IStreamRlsPolicyEnforcer
    {
        public List<ClaimsPrincipal> ObservedPrincipals { get; } = [];

        public ValueTask<StreamSecurityDecision> EvaluateAndMaskAsync(CdcEvent cdcEvent, ClaimsPrincipal subscriber, CancellationToken ct = default)
        {
            ObservedPrincipals.Add(subscriber);
            if (requiredRole.Length > 0 && !subscriber.GetUserRoles().Contains(requiredRole))
            {
                return ValueTask.FromResult(StreamSecurityDecision.Denied("missing_required_role"));
            }

            return ValueTask.FromResult(new StreamSecurityDecision(true, cdcEvent.After ?? cdcEvent.Before));
        }
    }

    private sealed class MutableRoleResolver(params string[] initialRoles) : IRoleResolver
    {
        public HashSet<string> Roles { get; set; } = new(initialRoles, StringComparer.OrdinalIgnoreCase);
        public bool Degraded { get; set; }
        public bool ThrowNext { get; set; }
        public int ResolveCalls { get; private set; }

        public Task<RoleResolution> ResolveAsync(ResolvedIdentity identity, IdentityRealm realm, CancellationToken cancellationToken = default) =>
            ResolveRolesAsync(identity, cancellationToken);

        public Task<RoleResolution> ResolveRolesAsync(ResolvedIdentity identity, CancellationToken cancellationToken = default)
        {
            ResolveCalls++;
            if (ThrowNext)
            {
                throw new InvalidOperationException("Identity role provider unavailable");
            }

            var status = Degraded ? RoleResolutionStatus.Degraded : RoleResolutionStatus.Resolved;
            return Task.FromResult(new RoleResolution(
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                Degraded ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) : new HashSet<string>(Roles, StringComparer.OrdinalIgnoreCase),
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                Now,
                Now.AddMinutes(5),
                Degraded ? "degraded" : "resolved")
            {
                Status = status
            });
        }
    }

    private sealed class CountingIdentityStore : IIdentityStoreRepository
    {
        private readonly Dictionary<(string Tenant, string Realm, string UserKey), ScimUser> _users = new();
        private readonly Dictionary<(string Tenant, string Realm, string UserKey), IReadOnlySet<string>> _groups = new();

        public int LockCheckCalls { get; private set; }
        public int UserLookupCalls { get; private set; }
        public int EffectiveGroupCalls { get; private set; }

        public void SetUser(string tenant, string realm, ScimUser user, IReadOnlySet<string> groups)
        {
            var key = (tenant, realm, user.UserKey);
            _users[key] = user;
            _groups[key] = groups;
        }

        public Task<ScimUser?> GetUserAsync(TenantId tenantId, string realmId, string userKey, CancellationToken ct = default)
        {
            UserLookupCalls++;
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

        public Task<bool> IsSubjectLockedAsync(TenantId tenantId, string realmId, string userKey, CancellationToken ct = default)
        {
            LockCheckCalls++;
            return Task.FromResult(false);
        }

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

    private sealed class RecordingOutbox : IWebhookOutbox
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

    private sealed class EmptyChannel : ICdcEventChannel
    {
        public ValueTask PublishAsync(CdcEvent cdcEvent, CancellationToken ct = default) => ValueTask.CompletedTask;
        public async IAsyncEnumerable<CdcEvent> SubscribeAsync(string topic, [EnumeratorCancellation] CancellationToken ct = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }
}
