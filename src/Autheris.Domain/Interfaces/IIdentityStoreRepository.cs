namespace Autheris.Domain.Interfaces;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;

public interface IScimUserStore
{
    Task<ScimUser?> GetUserAsync(string realmId, string userKey, CancellationToken ct = default);

    /// <summary>
    /// True when another realm holds a user with the same <paramref name="userKey"/>, so a bare
    /// (realm-less) subject form of that key cannot be attributed to <paramref name="realmId"/> alone. The default is
    /// fail-closed: a store that cannot tell reports the key as ambiguous.
    /// </summary>
    Task<bool> UserKeyExistsInOtherRealmAsync(string realmId, string userKey, CancellationToken ct = default) => Task.FromResult(true);
    Task<ScimUser?> GetUserByExternalIdAsync(string realmId, string externalId, CancellationToken ct = default);
    Task<ScimUser?> GetUserByUserNameAsync(string realmId, string userName, CancellationToken ct = default);
    Task<ScimUser?> GetUserByObjectSidAsync(string realmId, string objectSid, CancellationToken ct = default);
    Task<ScimUser?> GetUserByImmutableIdAsync(string realmId, string onPremisesImmutableId, CancellationToken ct = default);
    Task<ScimUser?> GetUserByEntraObjectIdAsync(string realmId, string entraObjectId, CancellationToken ct = default);
    Task<ScimUser?> GetUserByUpnAsync(string realmId, string userPrincipalName, CancellationToken ct = default);
    Task<IReadOnlyList<ScimUser>> GetUsersByEntraObjectIdOrExternalIdAsync(string realmId, string identifier, CancellationToken ct = default);
    Task<IReadOnlyList<ScimUser>> GetUsersByUpnOrUserNameAsync(string realmId, string userPrincipalName, CancellationToken ct = default);
    Task UpsertUserAsync(ScimUser user, string realmId, CancellationToken ct = default);
    Task CreateUserAsync(string realmId, ScimUser user, CancellationToken ct = default);
    Task UpdateUserAsync(string realmId, ScimUser user, CancellationToken ct = default);
    Task DeactivateUserAsync(string realmId, string userKey, CancellationToken ct = default);
    Task DeleteUserAsync(string realmId, string userKey, CancellationToken ct = default);
    /// <summary>Total number of users of the realm, or null when the store cannot count (the list response then reports what it knows).</summary>
    Task<int?> CountUsersAsync(string realmId, CancellationToken ct = default) => Task.FromResult<int?>(null);
    Task<IReadOnlyList<ScimUser>> ListUsersAsync(string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default);
}

public sealed record EffectiveScimGroupsResult(
    IReadOnlySet<string> GroupObjectSids,
    bool MaxDepthExceeded,
    bool HasNonCanonicalSid = false,
    IReadOnlySet<string>? GroupIds = null);

public interface IScimGroupStore
{
    Task<ScimGroup?> GetGroupAsync(string realmId, string groupId, CancellationToken ct = default);
    Task<ScimGroup?> GetGroupByExternalIdAsync(string realmId, string externalId, CancellationToken ct = default);
    Task<ScimGroup?> GetGroupByObjectSidAsync(string realmId, string objectSid, CancellationToken ct = default);
    Task<string?> GetGroupDisplayNameBySidAsync(Sid groupSid, CancellationToken ct = default) => Task.FromResult<string?>(null);
    Task<EffectiveScimGroupsResult> GetEffectiveGroupSidsForUserAsync(string realmId, string userKey, int maxDepth = 32, CancellationToken ct = default);
    Task UpsertGroupAsync(ScimGroup group, string realmId, CancellationToken ct = default);
    Task CreateGroupAsync(string realmId, ScimGroup group, CancellationToken ct = default);
    Task UpdateGroupAsync(string realmId, ScimGroup group, CancellationToken ct = default);
    /// <summary>Deletes the group and its memberships atomically; returns the user keys that were members (for role cache invalidation).</summary>
    Task<IReadOnlyList<string>> DeleteGroupAsync(string realmId, string groupId, CancellationToken ct = default);
    /// <summary>Total number of groups of the realm, or null when the store cannot count.</summary>
    Task<int?> CountGroupsAsync(string realmId, CancellationToken ct = default) => Task.FromResult<int?>(null);
    Task<IReadOnlyList<ScimGroup>> ListGroupsAsync(string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default);

    Task AddGroupMemberAsync(string realmId, string groupId, string userKey, CancellationToken ct = default);
    Task RemoveGroupMemberAsync(string realmId, string groupId, string userKey, CancellationToken ct = default);
    Task<IReadOnlyList<string>> GetGroupMembershipsForUserAsync(string realmId, string userKey, CancellationToken ct = default);
    Task<IReadOnlyList<string>> GetGroupMembersAsync(string realmId, string groupId, CancellationToken ct = default);

    Task AddGroupNestingEdgeAsync(string realmId, string parentGroupId, string childGroupId, CancellationToken ct = default);
    Task RemoveGroupNestingEdgeAsync(string realmId, string parentGroupId, string childGroupId, CancellationToken ct = default);
    Task<IReadOnlyList<string>> GetChildGroupIdsAsync(string realmId, string parentGroupId, CancellationToken ct = default);
    Task<IReadOnlyList<ScimGroupNestingEdge>> ListGroupNestingEdgesAsync(string realmId, CancellationToken ct = default);
}

public interface IScimProvisioningStore
{
    Task AddLockAsync(ScimLock lockEntry, CancellationToken ct = default);
    Task<bool> IsSubjectLockedAsync(string realmId, string userKey, CancellationToken ct = default);
    Task<IReadOnlyList<ScimLock>> GetLocksAsync(string realmId, CancellationToken ct = default);
    /// <summary>
    /// Counts the locks of the realm whose source is one of <paramref name="sources"/> and whose lock time is at or after
    /// <paramref name="sinceUtc"/>, stopping at <paramref name="cap"/> (bounded scan). Also returns the oldest matching lock time.
    /// One row per user (distinct users).
    /// </summary>
    Task<ScimLockWindow> CountLocksSinceAsync(string realmId, IReadOnlyList<string> sources, DateTimeOffset sinceUtc, int cap, CancellationToken ct = default);
    Task RemoveLockAsync(string realmId, string userKey, CancellationToken ct = default);

    Task<ScimRealmSyncState?> GetRealmSyncStateAsync(string realmId, CancellationToken ct = default);
    Task UpsertRealmSyncStateAsync(string realmId, DateTimeOffset lastContactAt, DateTimeOffset? lastWriteAt, CancellationToken ct = default);
    Task<long> IncrementRealmDeprovisionEpochAsync(string realmId, CancellationToken ct = default);
}

public interface IIdentityStoreRepository : IScimUserStore, IScimGroupStore, IScimProvisioningStore
{
}
