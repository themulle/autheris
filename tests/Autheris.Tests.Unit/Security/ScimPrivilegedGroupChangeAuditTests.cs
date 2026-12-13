namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Notifications;
using Autheris.Application.Identity.Caching;
using Autheris.Application.Identity.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Governance;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Cache;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ScimPrivilegedGroupChangeAuditTests
{
    private const string RealmId = "workforce-entra";
    private const string OwnerGroupSid = "S-1-5-21-100-200-300-9101";
    private const string EmployeeGroupSid = "S-1-5-21-100-200-300-9102";
    private const string MappedGroupSid = "S-1-5-21-100-200-300-9103";
    private const string RegularGroupSid = "S-1-5-21-100-200-300-9104";

    [Fact]
    public async Task Owner_group_change_audited_and_notified()
    {
        var t0 = new DateTimeOffset(2026, 11, 22, 14, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(t0);
        var store = new ScimDeprovisioningTests.SharedDeprovisionStore();
        store.SeedUser("u-1", "oid-u-1", active: true);
        store.SeedGroup("g-owner", OwnerGroupSid);

        var domains = new StubGovernanceDomainRepository([
            new GovernanceDomain(
                Guid.NewGuid(),
                "finance-domain",
                "Finance",
                "owner@corp.example",
                new Sid(OwnerGroupSid),
                ProtectionClass.Confidential,
                CatalogVisibilityMode.OnRequest,
                IsSystemUnassigned: false,
                Version: 1,
                t0,
                t0)
        ]);

        var orderLog = new List<string>();
        var auditWriter = new OrderingAuditWriter(orderLog);
        var dispatcher = new RecordingNotificationDispatcher(orderLog);
        using var changeNotifier = new RedisGovernanceChangeChannel(timeProvider: time);
        var observedChanges = new List<GovernanceChangeEvent>();
        using var sub = changeNotifier.Subscribe(observedChanges.Add);

        var auditor = new PrivilegedGroupChangeAuditor(
            domainRepository: domains,
            auditWriter: auditWriter,
            notificationDispatcher: dispatcher);
        var roleCache = new RoleResolverCache(timeProvider: time, changeNotifier: changeNotifier);
        var scim = new ScimService(
            new OperationTrackingStore(store, orderLog),
            new IdentityDeprovisioningService(store, Autheris.Tests.Unit.TestSupport.NoOpGrantRevocation.Instance, roleResolverCache: roleCache, governanceChangeNotifier: changeNotifier, timeProvider: time),
            roleCache: roleCache,
            timeProvider: time,
            auditWriter: auditWriter,
            governanceChangeNotifier: changeNotifier,
            privilegedGroupAuditor: auditor);

        var patchAdd = new ScimPatchRequest(
            [ScimSchemaUris.PatchOp],
            [new ScimPatchOperation("add", "members", new[] { new ScimGroupMember("u-1") })]);
        await scim.PatchGroupAsync(RealmId, "g-owner", patchAdd);

        var privAudit = auditWriter.Entries.Single(e => e.EventType == AuditEventTypes.PrivilegedGroupMembershipChanged);
        privAudit.Decision.ShouldBe("ALLOW");
        privAudit.TenantId.ShouldBe(Tenant);
        privAudit.TargetTable.ShouldBe("IDENTITY_GROUP_MEMBERS");
        using (var doc = JsonDocument.Parse(privAudit.DetailsJson!))
        {
            doc.RootElement.GetProperty("group_id").GetString().ShouldBe("g-owner");
            doc.RootElement.GetProperty("categories").EnumerateArray().Select(x => x.GetString()).ShouldContain("tenant_owner_group");
        }

        dispatcher.Messages.Count.ShouldBe(1);
        dispatcher.Messages[0].EventType.ShouldBe(AuditEventTypes.PrivilegedGroupMembershipChanged);
        dispatcher.Messages[0].TenantId.ShouldBe(Tenant.Value);
        dispatcher.Messages[0].RealmId.ShouldBe(RealmId);
        dispatcher.Messages[0].SubjectOrGroupId.ShouldBe("g-owner");

        observedChanges.ShouldContain(c => c.TenantId == Tenant.Value && c.GroupId == "g-owner");

        // Fail-closed ordering: privileged audit occurs BEFORE DB write, dispatch occurs AFTER DB write.
        var auditIndex = orderLog.IndexOf($"AUDIT:{AuditEventTypes.PrivilegedGroupMembershipChanged}");
        var dbWriteIndex = orderLog.IndexOf("DB:ADD_MEMBER");
        var dispatchIndex = orderLog.IndexOf($"DISPATCH:{AuditEventTypes.PrivilegedGroupMembershipChanged}");
        auditIndex.ShouldBeGreaterThanOrEqualTo(0);
        dbWriteIndex.ShouldBeGreaterThan(auditIndex);
        dispatchIndex.ShouldBeGreaterThan(dbWriteIndex);
    }

    [Fact]
    public async Task Employee_and_role_mapped_group_changes_audited_and_notified()
    {
        var t0 = new DateTimeOffset(2026, 11, 22, 14, 15, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(t0);
        var store = new ScimDeprovisioningTests.SharedDeprovisionStore();
        store.SeedUser("u-2", "oid-u-2", active: true);
        store.SeedGroup("g-emp", EmployeeGroupSid);
        store.SeedGroup("g-mapped", MappedGroupSid);

        var rightRepo = new StubFunctionalRightRepository([
            new FunctionalRightMapping(
                RealmId,
                MappedGroupSid,
                FunctionalRight.GovernanceAdmin,
                ApprovedBy: "approver-alice",
                ApprovedAt: t0,
                RecertClass: "Privileged",
                CreatedBy: "creator-bob",
                CreatedAt: t0)
        ]);
        var employeeLookup = new StaticEmployeeGroupLookup([EmployeeGroupSid]);
        var auditWriter = new InMemoryAuditWriter();
        var dispatcher = new RecordingNotificationDispatcher();
        var auditor = new PrivilegedGroupChangeAuditor(
            functionalRightRepository: rightRepo,
            employeeGroupLookup: employeeLookup,
            auditWriter: auditWriter,
            notificationDispatcher: dispatcher);

        var scim = new ScimService(
            store,
            new IdentityDeprovisioningService(store, Autheris.Tests.Unit.TestSupport.NoOpGrantRevocation.Instance, timeProvider: time),
            timeProvider: time,
            auditWriter: auditWriter,
            privilegedGroupAuditor: auditor);

        await scim.PatchGroupAsync(RealmId, "g-emp",
            new ScimPatchRequest([ScimSchemaUris.PatchOp], [new ScimPatchOperation("add", "members", new[] { new ScimGroupMember("u-2") })]));
        await scim.PatchGroupAsync(RealmId, "g-mapped",
            new ScimPatchRequest([ScimSchemaUris.PatchOp], [new ScimPatchOperation("add", "members", new[] { new ScimGroupMember("u-2") })]));

        var privEntries = auditWriter.Entries
            .Where(e => e.EventType == AuditEventTypes.PrivilegedGroupMembershipChanged)
            .ToList();
        privEntries.Count.ShouldBe(2);
        privEntries[0].DetailsJson!.ShouldContain("employee_group");
        privEntries[1].DetailsJson!.ShouldContain("role_mapped_group");
        dispatcher.Messages.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Audit_failure_aborts_privileged_group_change_fail_closed()
    {
        var t0 = new DateTimeOffset(2026, 11, 22, 14, 30, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(t0);
        var store = new ScimDeprovisioningTests.SharedDeprovisionStore();
        store.SeedUser("u-3", "oid-u-3", active: true);
        store.SeedGroup("g-owner", OwnerGroupSid);

        var domains = new StubGovernanceDomainRepository([
            new GovernanceDomain(
                Guid.NewGuid(), "owner-domain", null, null,
                new Sid(OwnerGroupSid), ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest,
                false, 1, t0, t0)
        ]);
        var failingAudit = new InMemoryAuditWriter(failure: new AuditUnavailableException("Audit store unreachable"));
        var dispatcher = new RecordingNotificationDispatcher();
        using var notifier = new RedisGovernanceChangeChannel(timeProvider: time);
        var notified = new List<GovernanceChangeEvent>();
        using var sub = notifier.Subscribe(notified.Add);

        var auditor = new PrivilegedGroupChangeAuditor(
            domainRepository: domains,
            auditWriter: failingAudit,
            notificationDispatcher: dispatcher);
        var scim = new ScimService(
            store,
            new IdentityDeprovisioningService(store, Autheris.Tests.Unit.TestSupport.NoOpGrantRevocation.Instance, timeProvider: time),
            timeProvider: time,
            auditWriter: failingAudit,
            governanceChangeNotifier: notifier,
            privilegedGroupAuditor: auditor);

        await Should.ThrowAsync<AuditUnavailableException>(() =>
            scim.PatchGroupAsync(RealmId, "g-owner",
                new ScimPatchRequest([ScimSchemaUris.PatchOp], [new ScimPatchOperation("add", "members", new[] { new ScimGroupMember("u-3") })])));

        store.Memberships.ShouldNotContain(("g-owner", "u-3"));
        dispatcher.Messages.ShouldBeEmpty();
        notified.ShouldBeEmpty();
    }

    [Fact]
    public async Task Non_privileged_group_change_invalidates_caches_without_privileged_audit()
    {
        var t0 = new DateTimeOffset(2026, 11, 22, 14, 45, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(t0);
        var store = new ScimDeprovisioningTests.SharedDeprovisionStore();
        store.SeedUser("u-4", "oid-u-4", active: true);
        store.SeedGroup("g-regular", RegularGroupSid);

        var auditWriter = new InMemoryAuditWriter();
        var dispatcher = new RecordingNotificationDispatcher();
        using var notifier = new RedisGovernanceChangeChannel(timeProvider: time);
        var notified = new List<GovernanceChangeEvent>();
        using var sub = notifier.Subscribe(notified.Add);

        var auditor = new PrivilegedGroupChangeAuditor(
            domainRepository: new StubGovernanceDomainRepository([]),
            functionalRightRepository: new StubFunctionalRightRepository([]),
            employeeGroupLookup: EmptyEmployeeGroupLookup.Instance,
            auditWriter: auditWriter,
            notificationDispatcher: dispatcher);
        var scim = new ScimService(
            store,
            new IdentityDeprovisioningService(store, Autheris.Tests.Unit.TestSupport.NoOpGrantRevocation.Instance, timeProvider: time),
            timeProvider: time,
            auditWriter: auditWriter,
            governanceChangeNotifier: notifier,
            privilegedGroupAuditor: auditor);

        await scim.PatchGroupAsync(RealmId, "g-regular",
            new ScimPatchRequest([ScimSchemaUris.PatchOp], [new ScimPatchOperation("add", "members", new[] { new ScimGroupMember("u-4") })]));

        auditWriter.Entries.ShouldContain(e => e.EventType == AuditEventTypes.ScimGroupMembershipChanged);
        auditWriter.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.PrivilegedGroupMembershipChanged);
        dispatcher.Messages.ShouldBeEmpty();
        notified.ShouldContain(c => c.GroupId == "g-regular");
    }

    private sealed class OrderingAuditWriter(List<string>? orderLog = null) : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            orderLog?.Add($"AUDIT:{entry.EventType}");
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
    }

    private sealed class RecordingNotificationDispatcher(List<string>? orderLog = null) : IGovernanceNotificationDispatcher
    {
        public List<GovernanceNotificationMessage> Messages { get; } = [];

        public Task DispatchAsync(GovernanceNotificationMessage message, CancellationToken ct = default)
        {
            orderLog?.Add($"DISPATCH:{message.EventType}");
            Messages.Add(message);
            return Task.CompletedTask;
        }
    }

    private sealed class StaticEmployeeGroupLookup(IReadOnlyCollection<string> sids) : IEmployeeGroupLookup
    {
        public IReadOnlyCollection<string> GetEmployeeGroupSids() => sids;
    }

    private sealed class StubGovernanceDomainRepository(IReadOnlyList<GovernanceDomain> domains) : IGovernanceDomainRepository
    {
        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>(
                offset == 0 ? domains.Where(d => d.Tenant == tenant).Skip(offset).Take(limit).ToList() : []);

        public Task<GovernanceDomain?> GetAsync(Guid domainId, CancellationToken ct = default) =>
            Task.FromResult<GovernanceDomain?>(null);

        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> DeleteAsync(Guid domainId, int expectedVersion, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<GovernanceDomain> EnsureUnassignedAsync(CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task AssignTablesAsync(Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(Guid tableId, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task SetProtectionAsync(Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task SetTableProtectionAsync(Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<ContainerDefaults> GetContainerForTableAsync(Guid tableId, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class StubFunctionalRightRepository(IReadOnlyList<FunctionalRightMapping> mappings) : IFunctionalRightRepository
    {
        public Task<IReadOnlyList<FunctionalRightMapping>> GetMappingsAsync(string realmId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<FunctionalRightMapping>>(mappings.Where(m => m.TenantId == tenantId && m.RealmId == realmId).ToList());

        public Task<IReadOnlyList<FunctionalRightMapping>> GetApprovedMappingsForGroupsAndRolesAsync(
string realmId, IReadOnlyCollection<string> groupsAndRoles, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<FunctionalRightMapping>>(
                mappings.Where(m => m.TenantId == tenantId && m.RealmId == realmId && m.ApprovedBy is not null && groupsAndRoles.Contains(m.GroupOrRole, StringComparer.OrdinalIgnoreCase)).ToList());

        public Task<FunctionalRightMapping?> GetMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default) =>
            Task.FromResult<FunctionalRightMapping?>(null);

        public Task CreateMappingAsync(FunctionalRightMapping mapping, CancellationToken ct = default) => Task.CompletedTask;
        public Task DeleteMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class OperationTrackingStore(ScimDeprovisioningTests.SharedDeprovisionStore inner, List<string> log) : IIdentityStoreRepository
    {
        public Task<ScimUser?> GetUserAsync(string realmId, string userKey, CancellationToken ct = default) => inner.GetUserAsync(realmId, userKey, ct);
        public Task<ScimUser?> GetUserByExternalIdAsync(string realmId, string externalId, CancellationToken ct = default) => inner.GetUserByExternalIdAsync(realmId, externalId, ct);
        public Task<ScimUser?> GetUserByUserNameAsync(string realmId, string userName, CancellationToken ct = default) => inner.GetUserByUserNameAsync(realmId, userName, ct);
        public Task<ScimUser?> GetUserByObjectSidAsync(string realmId, string objectSid, CancellationToken ct = default) => inner.GetUserByObjectSidAsync(realmId, objectSid, ct);
        public Task<ScimUser?> GetUserByImmutableIdAsync(string realmId, string onPremisesImmutableId, CancellationToken ct = default) => inner.GetUserByImmutableIdAsync(realmId, onPremisesImmutableId, ct);
        public Task<ScimUser?> GetUserByEntraObjectIdAsync(string realmId, string entraObjectId, CancellationToken ct = default) => inner.GetUserByEntraObjectIdAsync(realmId, entraObjectId, ct);
        public Task<ScimUser?> GetUserByUpnAsync(string realmId, string userPrincipalName, CancellationToken ct = default) => inner.GetUserByUpnAsync(realmId, userPrincipalName, ct);
        public Task<IReadOnlyList<ScimUser>> GetUsersByEntraObjectIdOrExternalIdAsync(string realmId, string identifier, CancellationToken ct = default) => inner.GetUsersByEntraObjectIdOrExternalIdAsync(realmId, identifier, ct);
        public Task<IReadOnlyList<ScimUser>> GetUsersByUpnOrUserNameAsync(string realmId, string userPrincipalName, CancellationToken ct = default) => inner.GetUsersByUpnOrUserNameAsync(realmId, userPrincipalName, ct);
        public Task UpsertUserAsync(ScimUser user, string realmId, CancellationToken ct = default) => inner.UpsertUserAsync(user, realmId, ct);
        public Task CreateUserAsync(string realmId, ScimUser user, CancellationToken ct = default) => inner.CreateUserAsync(realmId, user, ct);
        public Task UpdateUserAsync(string realmId, ScimUser user, CancellationToken ct = default) => inner.UpdateUserAsync(realmId, user, ct);
        public Task DeactivateUserAsync(string realmId, string userKey, CancellationToken ct = default) => inner.DeactivateUserAsync(realmId, userKey, ct);
        public Task DeleteUserAsync(string realmId, string userKey, CancellationToken ct = default) => inner.DeleteUserAsync(realmId, userKey, ct);
        public Task<IReadOnlyList<ScimUser>> ListUsersAsync(string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default) => inner.ListUsersAsync(realmId, startIndex, count, filter, ct);
        public Task<ScimGroup?> GetGroupAsync(string realmId, string groupId, CancellationToken ct = default) => inner.GetGroupAsync(realmId, groupId, ct);
        public Task<ScimGroup?> GetGroupByExternalIdAsync(string realmId, string externalId, CancellationToken ct = default) => inner.GetGroupByExternalIdAsync(realmId, externalId, ct);
        public Task<ScimGroup?> GetGroupByObjectSidAsync(string realmId, string objectSid, CancellationToken ct = default) => inner.GetGroupByObjectSidAsync(realmId, objectSid, ct);
        public Task UpsertGroupAsync(ScimGroup group, string realmId, CancellationToken ct = default) => inner.UpsertGroupAsync(group, realmId, ct);
        public Task CreateGroupAsync(string realmId, ScimGroup group, CancellationToken ct = default) => inner.CreateGroupAsync(realmId, group, ct);
        public Task UpdateGroupAsync(string realmId, ScimGroup group, CancellationToken ct = default) => inner.UpdateGroupAsync(realmId, group, ct);
        public Task<IReadOnlyList<string>> DeleteGroupAsync(string realmId, string groupId, CancellationToken ct = default) => inner.DeleteGroupAsync(realmId, groupId, ct);
        public Task<IReadOnlyList<ScimGroup>> ListGroupsAsync(string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default) => inner.ListGroupsAsync(realmId, startIndex, count, filter, ct);
        public Task AddGroupMemberAsync(string realmId, string groupId, string userKey, CancellationToken ct = default)
        {
            log.Add("DB:ADD_MEMBER");
            return inner.AddGroupMemberAsync(realmId, groupId, userKey, ct);
        }
        public Task RemoveGroupMemberAsync(string realmId, string groupId, string userKey, CancellationToken ct = default)
        {
            log.Add("DB:REMOVE_MEMBER");
            return inner.RemoveGroupMemberAsync(realmId, groupId, userKey, ct);
        }
        public Task<IReadOnlyList<string>> GetGroupMembershipsForUserAsync(string realmId, string userKey, CancellationToken ct = default) => inner.GetGroupMembershipsForUserAsync(realmId, userKey, ct);
        public Task<IReadOnlyList<string>> GetGroupMembersAsync(string realmId, string groupId, CancellationToken ct = default) => inner.GetGroupMembersAsync(realmId, groupId, ct);
        public Task AddGroupNestingEdgeAsync(string realmId, string parentGroupId, string childGroupId, CancellationToken ct = default) => inner.AddGroupNestingEdgeAsync(realmId, parentGroupId, childGroupId, ct);
        public Task RemoveGroupNestingEdgeAsync(string realmId, string parentGroupId, string childGroupId, CancellationToken ct = default) => inner.RemoveGroupNestingEdgeAsync(realmId, parentGroupId, childGroupId, ct);
        public Task<IReadOnlyList<string>> GetChildGroupIdsAsync(string realmId, string parentGroupId, CancellationToken ct = default) => inner.GetChildGroupIdsAsync(realmId, parentGroupId, ct);
        public Task<IReadOnlyList<ScimGroupNestingEdge>> ListGroupNestingEdgesAsync(string realmId, CancellationToken ct = default) => inner.ListGroupNestingEdgesAsync(realmId, ct);
        public Task<EffectiveScimGroupsResult> GetEffectiveGroupSidsForUserAsync(string realmId, string userKey, int maxDepth = 32, CancellationToken ct = default) => inner.GetEffectiveGroupSidsForUserAsync(realmId, userKey, maxDepth, ct);
        public Task AddLockAsync(ScimLock lockEntry, CancellationToken ct = default) => inner.AddLockAsync(lockEntry, ct);
        public Task<bool> IsSubjectLockedAsync(string realmId, string userKey, CancellationToken ct = default) => inner.IsSubjectLockedAsync(realmId, userKey, ct);
        public Task<IReadOnlyList<ScimLock>> GetLocksAsync(string realmId, CancellationToken ct = default) => inner.GetLocksAsync(realmId, ct);
        public Task<ScimLockWindow> CountLocksSinceAsync(string realmId, IReadOnlyList<string> sources, DateTimeOffset sinceUtc, int cap, CancellationToken ct = default) => inner.CountLocksSinceAsync(realmId, sources, sinceUtc, cap, ct);
        public Task RemoveLockAsync(string realmId, string userKey, CancellationToken ct = default) => inner.RemoveLockAsync(realmId, userKey, ct);
        public Task<ScimRealmSyncState?> GetRealmSyncStateAsync(string realmId, CancellationToken ct = default) => inner.GetRealmSyncStateAsync(realmId, ct);
        public Task UpsertRealmSyncStateAsync(string realmId, DateTimeOffset lastContactAt, DateTimeOffset? lastWriteAt, CancellationToken ct = default) => inner.UpsertRealmSyncStateAsync(realmId, lastContactAt, lastWriteAt, ct);
        public Task<long> IncrementRealmDeprovisionEpochAsync(string realmId, CancellationToken ct = default) => inner.IncrementRealmDeprovisionEpochAsync(realmId, ct);
    }
}
