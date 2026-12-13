using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>IIdentityStoreRepository</c> (SCIM users, groups, memberships, nesting, locks and realm sync state) across PostgreSQL and
/// SQL Server engines. Every row is keyed by tenant and realm first; deprovisioning steps bump the realm deprovision epoch.
/// </summary>
public abstract class IdentityStoreContract : GovernanceContractBase
{
    private const string Realm = "realm-1";
    private static readonly DateTimeOffset Now = new(2026, 10, 23, 8, 0, 0, TimeSpan.Zero);

    private IIdentityStoreRepository Repo => Store.IdentityStore;

    private static string Id(string prefix) => prefix + "-" + Guid.NewGuid().ToString("N")[..8];

    private static ScimUser User(string key, string? externalId = null, bool active = true, DateTimeOffset? created = null) =>
        new(key, externalId ?? "ext-" + key, key + "@example.com", "Display " + key, key + "@example.com", active, active ? null : Now, created ?? Now, created ?? Now);

    private static ScimGroup Group(string key, string name = "Group", string? externalId = null) =>
        new(key, externalId ?? "ext-" + key, name, null, Now, Now);

    private async Task<(string User, string Group)> UserInGroupAsync()
    {
        var user = Id("u");
        var group = Id("g");
        await Repo.UpsertUserAsync(User(user), Realm);
        await Repo.UpsertGroupAsync(Group(group), Realm);
        await Repo.AddGroupMemberAsync(Realm, group, user);
        return (user, group);
    }

    private async Task<long> EpochAsync() =>
        (await Repo.GetRealmSyncStateAsync(Realm))?.DeprovisionEpoch ?? 0;

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;
        var (user, group) = await UserInGroupAsync();
        await Repo.AddLockAsync(new ScimLock(Realm, user, "reason", "SCIM_DELETE", Now));
        await Repo.AddGroupNestingEdgeAsync(Realm, group, Id("child"));
        await Repo.UpsertRealmSyncStateAsync(Realm, Now, Now);

        (await Repo.GetUserAsync(Realm, user)).ShouldBeNull();
        (await Repo.GetUserByExternalIdAsync(Realm, "ext-" + user)).ShouldBeNull();
        (await Repo.ListUsersAsync(Realm)).ShouldBeEmpty();
        (await Repo.GetGroupAsync(Realm, group)).ShouldBeNull();
        (await Repo.ListGroupsAsync(Realm)).ShouldBeEmpty();
        (await Repo.GetGroupMembersAsync(Realm, group)).ShouldBeEmpty();
        (await Repo.GetGroupMembershipsForUserAsync(Realm, user)).ShouldBeEmpty();
        (await Repo.ListGroupNestingEdgesAsync(Realm)).ShouldBeEmpty();
        (await Repo.IsSubjectLockedAsync(Realm, user)).ShouldBeFalse();
        (await Repo.GetLocksAsync(Realm)).ShouldBeEmpty();
        (await Repo.CountLocksSinceAsync(Realm, ["SCIM_DELETE"], Now.AddHours(-1), 10)).Count.ShouldBe(0);
        (await Repo.GetRealmSyncStateAsync(Realm)).ShouldBeNull();
        (await Repo.GetUserAsync("realm-other", user)).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;
        var key = Id("u");
        var groupKey = Id("g");
        foreach (var tenant in new[] { Store.TenantA, Store.TenantB })
        {
            await Repo.UpsertUserAsync(User(key), Realm);
            await Repo.UpsertGroupAsync(Group(groupKey), Realm);
            await Repo.AddGroupMemberAsync(Realm, groupKey, key);
            await Repo.AddLockAsync(new ScimLock(Realm, key, "reason", "SCIM_DELETE", Now));
        }

        await Repo.DeactivateUserAsync(Realm, key);
        await Repo.RemoveLockAsync(Realm, key);
        await Repo.RemoveGroupMemberAsync(Realm, groupKey, key);
        (await Repo.DeleteGroupAsync(Realm, groupKey)).ShouldBeEmpty();
        await Repo.DeleteUserAsync(Realm, key);
        await Repo.IncrementRealmDeprovisionEpochAsync(Realm);

        var kept = (await Repo.GetUserAsync(Realm, key)).ShouldNotBeNull();
        kept.Active.ShouldBeTrue();
        (await Repo.GetGroupAsync(Realm, groupKey)).ShouldNotBeNull();
        (await Repo.GetGroupMembersAsync(Realm, groupKey)).ShouldBe([key]);
        (await Repo.IsSubjectLockedAsync(Realm, key)).ShouldBeTrue();
        (await EpochAsync()).ShouldBe(0);
        (await Repo.GetUserAsync(Realm, key)).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_unparseable_tenant_id_throws()
    {
        if (!Store.IsAvailable) return;
        var key = Id("u");

        Should.Throw<ArgumentException>(() => { _ = new TenantId("invalid tenant!"); });
        await Should.ThrowAsync<ArgumentException>(() => Repo.GetUserAsync(Realm, key));
        await Should.ThrowAsync<ArgumentException>(() => Repo.UpsertUserAsync(User(key), Realm));
        await Should.ThrowAsync<ArgumentException>(() => Repo.DeactivateUserAsync(Realm, key));
        await Should.ThrowAsync<ArgumentException>(() => Repo.DeleteUserAsync(Realm, key));
        await Should.ThrowAsync<ArgumentException>(() => Repo.ListUsersAsync(Realm));
        await Should.ThrowAsync<ArgumentException>(() => Repo.GetGroupAsync(Realm, key));
        await Should.ThrowAsync<ArgumentException>(() => Repo.UpsertGroupAsync(Group(key), Realm));
        await Should.ThrowAsync<ArgumentException>(() => Repo.DeleteGroupAsync(Realm, key));
        await Should.ThrowAsync<ArgumentException>(() => Repo.AddGroupMemberAsync(Realm, key, key));
        await Should.ThrowAsync<ArgumentException>(() => Repo.AddLockAsync(new ScimLock(Realm, key, "reason", "SCIM_DELETE", Now)));
        await Should.ThrowAsync<ArgumentException>(() => Repo.IsSubjectLockedAsync(Realm, key));
        await Should.ThrowAsync<ArgumentException>(() => Repo.GetLocksAsync(Realm));
        await Should.ThrowAsync<ArgumentException>(() => Repo.GetRealmSyncStateAsync(Realm));
        await Should.ThrowAsync<ArgumentException>(() => Repo.IncrementRealmDeprovisionEpochAsync(Realm));

        (await Repo.ListUsersAsync(Realm)).ShouldBeEmpty();
        (await Repo.ListGroupsAsync(Realm)).ShouldBeEmpty();
        (await Repo.GetLocksAsync(Realm)).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;
        var key = Id("u");
        var group = Id("g");
        await Repo.UpsertUserAsync(User(key), Realm);
        await Repo.UpsertGroupAsync(Group(group), Realm);

        await Repo.UpsertUserAsync(User(key) with { DisplayName = "Renamed" }, Realm);
        await Repo.UpsertGroupAsync(Group(group, "Renamed"), Realm);
        await Repo.AddGroupMemberAsync(Realm, group, key);
        await Repo.AddGroupMemberAsync(Realm, group, key);
        await Repo.AddGroupNestingEdgeAsync(Realm, group, "child-1");
        await Repo.AddGroupNestingEdgeAsync(Realm, group, "child-1");
        await Repo.AddLockAsync(new ScimLock(Realm, key, "first", "SCIM_PUT", Now));
        await Repo.AddLockAsync(new ScimLock(Realm, key, "second", "SCIM_DELETE", Now.AddMinutes(1)));
        await Repo.UpsertRealmSyncStateAsync(Realm, Now, Now);
        await Repo.UpsertRealmSyncStateAsync(Realm, Now.AddMinutes(5), null);

        (await Repo.ListUsersAsync(Realm)).ShouldHaveSingleItem().DisplayName.ShouldBe("Renamed");
        (await Repo.ListGroupsAsync(Realm)).ShouldHaveSingleItem().DisplayName.ShouldBe("Renamed");
        (await Repo.GetGroupMembersAsync(Realm, group)).ShouldBe([key]);
        (await Repo.ListGroupNestingEdgesAsync(Realm)).ShouldHaveSingleItem().ChildGroupId.ShouldBe("child-1");
        var locked = (await Repo.GetLocksAsync(Realm)).ShouldHaveSingleItem();
        locked.Reason.ShouldBe("second");
        locked.Source.ShouldBe("SCIM_DELETE");
        locked.LockedAt.ShouldBe(Now.AddMinutes(1));
        var state = (await Repo.GetRealmSyncStateAsync(Realm)).ShouldNotBeNull();
        state.LastContactAt.ShouldBe(Now.AddMinutes(5));
        state.LastWriteAt.ShouldBe(Now);
        state.DeprovisionEpoch.ShouldBe(0);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;
        var first = Id("u");
        var second = Id("u");
        await Repo.CreateUserAsync(Realm, User(first, "shared-ext"));
        var firstGroup = Id("g");
        await Repo.CreateGroupAsync(Realm, Group(firstGroup, externalId: "shared-group-ext"));

        var user = await Should.ThrowAsync<ScimUniquenessConflictException>(
            () => Repo.CreateUserAsync(Realm, User(second, "shared-ext")));
        var group = await Should.ThrowAsync<ScimUniquenessConflictException>(
            () => Repo.CreateGroupAsync(Realm, Group(Id("g"), externalId: "shared-group-ext")));

        user.AttributeName.ShouldBe("externalId");
        group.AttributeName.ShouldBe("externalId");
        (await Repo.GetUserAsync(Realm, second)).ShouldBeNull();
        (await Repo.ListUsersAsync(Realm)).ShouldHaveSingleItem().Id.ShouldBe(first);
        (await Repo.ListGroupsAsync(Realm)).ShouldHaveSingleItem().Id.ShouldBe(firstGroup);

        // The key is scoped by tenant and realm, and re-creating the same user key updates in place.
        await Repo.CreateUserAsync(Realm, User(second, "shared-ext"));
        await Repo.CreateUserAsync("realm-2", User(second, "shared-ext"));
        await Repo.CreateUserAsync(Realm, User(first, "shared-ext"));
        (await Repo.ListUsersAsync(Realm)).ShouldHaveSingleItem().Id.ShouldBe(first);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;
        foreach (var n in new[] { 3, 1, 4, 2, 0 })
        {
            await Repo.UpsertUserAsync(User($"p-{n:D2}"), Realm);
            await Repo.UpsertGroupAsync(Group($"p-{n:D2}"), Realm);
        }

        (await Repo.ListUsersAsync(Realm, 1, 2)).Select(u => u.Id).ShouldBe(["p-00", "p-01"]);
        (await Repo.ListUsersAsync(Realm, 3, 2)).Select(u => u.Id).ShouldBe(["p-02", "p-03"]);
        (await Repo.ListUsersAsync(Realm, 5, 2)).Select(u => u.Id).ShouldBe(["p-04"]);
        (await Repo.ListUsersAsync(Realm, 6, 2)).ShouldBeEmpty();
        (await Repo.ListUsersAsync(Realm, 0, 2)).Select(u => u.Id).ShouldBe(["p-00", "p-01"]);
        (await Repo.ListGroupsAsync(Realm, 2, 3)).Select(g => g.Id).ShouldBe(["p-01", "p-02", "p-03"]);
        (await Repo.ListUsersAsync(Realm, 1, 2)).Select(u => u.Id).ShouldBe(["p-00", "p-01"]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;
        var realm = Id("realm");
        var now = Now;
        for (var i = 0; i < 5; i++)
        {
            await Repo.UpsertUserAsync(User($"c-{i}"), realm);
            await Repo.AddLockAsync(new ScimLock(realm, $"c-{i}", "r", "SCIM_DELETE", now.AddMinutes(-i)));
        }

        // The store itself applies no page cap (callers clamp): an oversized page returns everything, never an error.
        (await Repo.ListUsersAsync(realm, 1, 100000)).Count.ShouldBe(5);

        // The lock window scan is bounded by its cap, and a non-positive cap or an empty source list reads nothing.
        (await Repo.CountLocksSinceAsync(realm, ["SCIM_DELETE"], now.AddHours(-1), 3)).Count.ShouldBe(3);
        (await Repo.CountLocksSinceAsync(realm, ["SCIM_DELETE"], now.AddHours(-1), 100000)).Count.ShouldBe(5);
        (await Repo.CountLocksSinceAsync(realm, ["SCIM_DELETE"], now.AddHours(-1), 0)).Count.ShouldBe(0);
        (await Repo.CountLocksSinceAsync(realm, [], now.AddHours(-1), 10)).Count.ShouldBe(0);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;
        var (user, group) = await UserInGroupAsync();
        var (otherUser, otherGroup) = await UserInGroupAsync();
        await Repo.AddLockAsync(new ScimLock(Realm, user, "reason", "SCIM_DELETE", Now));

        await Repo.DeactivateUserAsync(Realm, user);
        (await Repo.GetGroupMembershipsForUserAsync(Realm, user)).ShouldBeEmpty();
        (await Repo.GetGroupMembersAsync(Realm, group)).ShouldBeEmpty();
        (await Repo.GetUserAsync(Realm, user))!.Active.ShouldBeFalse();

        await Repo.DeleteUserAsync(Realm, user);
        await Repo.RemoveLockAsync(Realm, user);
        await Repo.DeleteGroupAsync(Realm, otherGroup);

        (await Repo.GetUserAsync(Realm, user)).ShouldBeNull();
        (await Repo.IsSubjectLockedAsync(Realm, user)).ShouldBeFalse();
        (await Repo.GetLocksAsync(Realm)).ShouldBeEmpty();
        (await Repo.GetGroupAsync(Realm, otherGroup)).ShouldBeNull();
        (await Repo.ListGroupsAsync(Realm)).ShouldHaveSingleItem().Id.ShouldBe(group);
        (await Repo.GetGroupMembershipsForUserAsync(Realm, otherUser)).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public async Task User_RoundTrip_AllColumns_IncludingInactiveAndNullTimestamps()
    {
        if (!Store.IsAvailable) return;
        var key = Id("u");
        var created = Now.AddDays(-2);
        var deactivated = Now.AddHours(-1);

        await Repo.UpsertUserAsync(
            new ScimUser(key, "ext-" + key, "user@example.com", "Display", "user@example.com", false, deactivated, created, created), Realm);

        var read = (await Repo.GetUserAsync(Realm, key)).ShouldNotBeNull();
        read.Active.ShouldBeFalse();
        read.DeactivatedAt.ShouldBe(deactivated);
        read.CreatedAt.ShouldBe(created);

        var key2 = Id("u");
        await Repo.UpsertUserAsync(new ScimUser(key2, "ext-" + key2, "second@example.com", null, null, true, null, created, created), Realm);
        var active = (await Repo.GetUserAsync(Realm, key2)).ShouldNotBeNull();
        active.Active.ShouldBeTrue();
        active.DeactivatedAt.ShouldBeNull();
        active.Email.ShouldBeNull();
        (await Repo.GetUserByExternalIdAsync(Realm, "ext-" + key2))!.Id.ShouldBe(key2);
    }

    [RequiresContainerRuntimeFact]
    public async Task User_Deactivate_SetsInactiveAndTimestamp()
    {
        if (!Store.IsAvailable) return;
        var key = Id("u");
        await Repo.UpsertUserAsync(User(key), Realm);

        await Repo.DeactivateUserAsync(Realm, key);

        var read = (await Repo.GetUserAsync(Realm, key)).ShouldNotBeNull();
        read.Active.ShouldBeFalse();
        read.DeactivatedAt.ShouldNotBeNull();
    }

    [RequiresContainerRuntimeFact]
    public async Task Lock_RoundTrip_LockedAtPreserved()
    {
        if (!Store.IsAvailable) return;
        var key = Id("u");
        var lockedAt = Now.AddMinutes(-5);

        await Repo.AddLockAsync(new ScimLock(Realm, key, "reason", "SCIM_DELETE", lockedAt));

        (await Repo.IsSubjectLockedAsync(Realm, key)).ShouldBeTrue();
        (await Repo.GetLocksAsync(Realm)).ShouldContain(l => l.UserKey == key && l.LockedAt == lockedAt);
        await Repo.RemoveLockAsync(Realm, key);
        (await Repo.IsSubjectLockedAsync(Realm, key)).ShouldBeFalse();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task WAVE3_SCIM_T10_CountLocksSince_ScopedDistinctWindowedAndBounded()
    {
        if (!Store.IsAvailable) return;
        var realm = Id("realm");
        var other = Id("realm");
        var now = Now;
        string[] scim = ["SCIM_PUT", "SCIM_PATCH", "SCIM_DELETE"];

        await Repo.AddLockAsync(new ScimLock(realm, "a", "r", "SCIM_DELETE", now.AddMinutes(-30)));
        await Repo.AddLockAsync(new ScimLock(realm, "b", "r", "SCIM_PUT", now.AddMinutes(-20)));
        await Repo.AddLockAsync(new ScimLock(realm, "c", "r", "SCIM_PATCH", now.AddMinutes(-10)));
        await Repo.AddLockAsync(new ScimLock(realm, "old", "r", "SCIM_DELETE", now.AddMinutes(-90)));
        await Repo.AddLockAsync(new ScimLock(realm, "admin", "r", "admin-sid", now.AddMinutes(-5)));
        await Repo.AddLockAsync(new ScimLock(other, "x", "r", "SCIM_DELETE", now.AddMinutes(-5)));
        await Repo.AddLockAsync(new ScimLock(realm, "y", "r", "SCIM_DELETE", now.AddMinutes(-5)));
        // a repeat on an already-locked user is one row, still counted once
        await Repo.AddLockAsync(new ScimLock(realm, "a", "r", "SCIM_DELETE", now.AddMinutes(-29)));

        var window = await Repo.CountLocksSinceAsync(realm, scim, now.AddMinutes(-60), 100);
        window.Count.ShouldBe(3);
        window.Oldest.ShouldBe(now.AddMinutes(-29));

        (await Repo.CountLocksSinceAsync(realm, scim, now.AddMinutes(-60), 2)).Count.ShouldBe(2);
        var empty = await Repo.CountLocksSinceAsync(Id("none"), scim, now.AddMinutes(-60), 5);
        (empty.Count, empty.Oldest).ShouldBe((0, null));
    }

    [RequiresContainerRuntimeFact]
    public async Task DeleteGroup_RemovesMemberships_AndReturnsFormerMembers()
    {
        if (!Store.IsAvailable) return;
        var (user, group) = await UserInGroupAsync();
        (await Repo.GetGroupMembershipsForUserAsync(Realm, user)).ShouldContain(group);

        var former = await Repo.DeleteGroupAsync(Realm, group);

        former.ShouldContain(user);
        (await Repo.GetGroupMembershipsForUserAsync(Realm, user)).ShouldNotContain(group);
        (await Repo.GetGroupMembersAsync(Realm, group)).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public async Task DeleteGroup_RecreatedSameId_HasNoStaleMembers()
    {
        if (!Store.IsAvailable) return;
        var (user, group) = await UserInGroupAsync();
        await Repo.DeleteGroupAsync(Realm, group);

        await Repo.UpsertGroupAsync(Group(group, "Recreated"), Realm);

        (await Repo.GetGroupMembershipsForUserAsync(Realm, user)).ShouldNotContain(group);
    }

    [RequiresContainerRuntimeFact]
    public async Task DeleteGroup_RemovesNestingEdgesOfTheGroup()
    {
        if (!Store.IsAvailable) return;
        var parent = Id("g");
        var middle = Id("g");
        var child = Id("g");
        await Repo.AddGroupNestingEdgeAsync(Realm, parent, middle);
        await Repo.AddGroupNestingEdgeAsync(Realm, middle, child);
        (await Repo.GetChildGroupIdsAsync(Realm, parent)).ShouldBe([middle]);

        await Repo.DeleteGroupAsync(Realm, middle);

        (await Repo.ListGroupNestingEdgesAsync(Realm)).ShouldBeEmpty();
        (await Repo.GetChildGroupIdsAsync(Realm, parent)).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public async Task DeleteUser_RemovesMemberships_KeepsLock()
    {
        if (!Store.IsAvailable) return;
        var (user, group) = await UserInGroupAsync();
        await Repo.AddLockAsync(new ScimLock(Realm, user, "deprovisioned", "SCIM_DELETE", Now));

        await Repo.DeleteUserAsync(Realm, user);

        (await Repo.GetUserAsync(Realm, user)).ShouldBeNull();
        (await Repo.GetGroupMembersAsync(Realm, group)).ShouldNotContain(user);
        (await Repo.IsSubjectLockedAsync(Realm, user)).ShouldBeTrue();
    }

    [RequiresContainerRuntimeFact]
    public async Task Memberships_OrphanRow_NotReturned()
    {
        if (!Store.IsAvailable) return;
        var user = Id("u");
        var missingGroup = Id("g");

        // SCIM may add members before the group exists; such an orphan never resolves to a group.
        await Repo.AddGroupMemberAsync(Realm, missingGroup, user);

        (await Repo.GetGroupMembershipsForUserAsync(Realm, user)).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task DeprovisioningSteps_BumpTheRealmEpochOnce_AndPlainWritesDoNot()
    {
        if (!Store.IsAvailable) return;
        var (user, group) = await UserInGroupAsync();
        (await EpochAsync()).ShouldBe(0);

        (await Repo.IncrementRealmDeprovisionEpochAsync(Realm)).ShouldBe(1);
        await Repo.UpsertUserAsync(User(user) with { DisplayName = "Renamed" }, Realm);
        await Repo.DeleteGroupAsync(Realm, group);
        (await EpochAsync()).ShouldBe(1);

        await Repo.DeactivateUserAsync(Realm, user);
        (await EpochAsync()).ShouldBe(2);
        await Repo.UpdateUserAsync(Realm, User(user, active: false));
        (await EpochAsync()).ShouldBe(3);
        await Repo.DeleteUserAsync(Realm, user);
        (await EpochAsync()).ShouldBe(4);
        (await EpochAsync()).ShouldBe(0);
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlIdentityStoreContractTests(GovernancePostgresFixture fixture) : IdentityStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "identity_store_contract");
}

[Collection(GovernanceSqlServer2Collection.Name)]
public sealed class SqlServerIdentityStoreContractTests(GovernanceSqlServerFixture fixture) : IdentityStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "identity_store_contract");
}
