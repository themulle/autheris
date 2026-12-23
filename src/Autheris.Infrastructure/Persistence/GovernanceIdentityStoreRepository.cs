namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;

/// <summary>
/// SCIM users, groups, nesting edges, locks and realm sync state in the governance database. A standalone store over
/// <see cref="IGovernanceDbSession"/>, registered directly on <see cref="IIdentityStoreRepository"/>.
/// </summary>
public sealed class GovernanceIdentityStoreRepository(IGovernanceDbSession session) : IIdentityStoreRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));
    private IdentityStore? _identityStore;

    private IdentityStore IdentityStoreInstance => _identityStore ??= new IdentityStore(
        _session.Dialect,
        async (_, ct) =>
        {
            var connection = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
            return new IdentityStoreScope(connection, connection.DisposeAsync);
        });

    public Task<ScimUser?> GetUserAsync(string realmId, string userKey, CancellationToken ct = default) => IdentityStoreInstance.GetUserAsync(realmId, userKey, ct);
    public Task<bool> UserKeyExistsInOtherRealmAsync(string realmId, string userKey, CancellationToken ct = default) => IdentityStoreInstance.UserKeyExistsInOtherRealmAsync(realmId, userKey, ct);
    public Task<ScimUser?> GetUserByExternalIdAsync(string realmId, string externalId, CancellationToken ct = default) => IdentityStoreInstance.GetUserByExternalIdAsync(realmId, externalId, ct);
    public Task<ScimUser?> GetUserByUserNameAsync(string realmId, string userName, CancellationToken ct = default) => IdentityStoreInstance.GetUserByUserNameAsync(realmId, userName, ct);
    public Task<ScimUser?> GetUserByObjectSidAsync(string realmId, string objectSid, CancellationToken ct = default) => IdentityStoreInstance.GetUserByObjectSidAsync(realmId, objectSid, ct);
    public Task<ScimUser?> GetUserByImmutableIdAsync(string realmId, string onPremisesImmutableId, CancellationToken ct = default) => IdentityStoreInstance.GetUserByImmutableIdAsync(realmId, onPremisesImmutableId, ct);
    public Task<ScimUser?> GetUserByEntraObjectIdAsync(string realmId, string entraObjectId, CancellationToken ct = default) => IdentityStoreInstance.GetUserByEntraObjectIdAsync(realmId, entraObjectId, ct);
    public Task<ScimUser?> GetUserByUpnAsync(string realmId, string userPrincipalName, CancellationToken ct = default) => IdentityStoreInstance.GetUserByUpnAsync(realmId, userPrincipalName, ct);
    public Task<IReadOnlyList<ScimUser>> GetUsersByEntraObjectIdOrExternalIdAsync(string realmId, string identifier, CancellationToken ct = default) => IdentityStoreInstance.GetUsersByEntraObjectIdOrExternalIdAsync(realmId, identifier, ct);
    public Task<IReadOnlyList<ScimUser>> GetUsersByUpnOrUserNameAsync(string realmId, string userPrincipalName, CancellationToken ct = default) => IdentityStoreInstance.GetUsersByUpnOrUserNameAsync(realmId, userPrincipalName, ct);
    public Task UpsertUserAsync(ScimUser user, string realmId, CancellationToken ct = default) => IdentityStoreInstance.UpsertUserAsync(user, realmId, ct);
    public Task CreateUserAsync(string realmId, ScimUser user, CancellationToken ct = default) => IdentityStoreInstance.CreateUserAsync(realmId, user, ct);
    public Task UpdateUserAsync(string realmId, ScimUser user, CancellationToken ct = default) => IdentityStoreInstance.UpdateUserAsync(realmId, user, ct);
    public Task DeactivateUserAsync(string realmId, string userKey, CancellationToken ct = default) => IdentityStoreInstance.DeactivateUserAsync(realmId, userKey, ct);
    public Task DeleteUserAsync(string realmId, string userKey, CancellationToken ct = default) => IdentityStoreInstance.DeleteUserAsync(realmId, userKey, ct);
    public async Task<int?> CountUsersAsync(string realmId, CancellationToken ct = default) => await IdentityStoreInstance.CountUsersAsync(realmId, ct).ConfigureAwait(false);
    public Task<IReadOnlyList<ScimUser>> ListUsersAsync(string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default) => IdentityStoreInstance.ListUsersAsync(realmId, startIndex, count, filter, ct);

    public Task<ScimGroup?> GetGroupAsync(string realmId, string groupId, CancellationToken ct = default) => IdentityStoreInstance.GetGroupAsync(realmId, groupId, ct);
    public Task<ScimGroup?> GetGroupByExternalIdAsync(string realmId, string externalId, CancellationToken ct = default) => IdentityStoreInstance.GetGroupByExternalIdAsync(realmId, externalId, ct);
    public Task<ScimGroup?> GetGroupByObjectSidAsync(string realmId, string objectSid, CancellationToken ct = default) => IdentityStoreInstance.GetGroupByObjectSidAsync(realmId, objectSid, ct);
    public Task<string?> GetGroupDisplayNameBySidAsync(Sid groupSid, CancellationToken ct = default) => IdentityStoreInstance.GetGroupDisplayNameBySidAsync(groupSid, ct);
    public Task UpsertGroupAsync(ScimGroup group, string realmId, CancellationToken ct = default) => IdentityStoreInstance.UpsertGroupAsync(group, realmId, ct);
    public Task CreateGroupAsync(string realmId, ScimGroup group, CancellationToken ct = default) => IdentityStoreInstance.CreateGroupAsync(realmId, group, ct);
    public Task UpdateGroupAsync(string realmId, ScimGroup group, CancellationToken ct = default) => IdentityStoreInstance.UpdateGroupAsync(realmId, group, ct);
    public Task<IReadOnlyList<string>> DeleteGroupAsync(string realmId, string groupId, CancellationToken ct = default) => IdentityStoreInstance.DeleteGroupAsync(realmId, groupId, ct);
    public async Task<int?> CountGroupsAsync(string realmId, CancellationToken ct = default) => await IdentityStoreInstance.CountGroupsAsync(realmId, ct).ConfigureAwait(false);
    public Task<IReadOnlyList<ScimGroup>> ListGroupsAsync(string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default) => IdentityStoreInstance.ListGroupsAsync(realmId, startIndex, count, filter, ct);
    public Task AddGroupMemberAsync(string realmId, string groupId, string userKey, CancellationToken ct = default) => IdentityStoreInstance.AddGroupMemberAsync(realmId, groupId, userKey, ct);
    public Task RemoveGroupMemberAsync(string realmId, string groupId, string userKey, CancellationToken ct = default) => IdentityStoreInstance.RemoveGroupMemberAsync(realmId, groupId, userKey, ct);
    public Task<IReadOnlyList<string>> GetGroupMembershipsForUserAsync(string realmId, string userKey, CancellationToken ct = default) => IdentityStoreInstance.GetGroupMembershipsForUserAsync(realmId, userKey, ct);
    public Task<EffectiveScimGroupsResult> GetEffectiveGroupSidsForUserAsync(string realmId, string userKey, int maxDepth = 32, CancellationToken ct = default) => IdentityStoreInstance.GetEffectiveGroupSidsForUserAsync(realmId, userKey, maxDepth, ct);
    public Task<IReadOnlyList<string>> GetGroupMembersAsync(string realmId, string groupId, CancellationToken ct = default) => IdentityStoreInstance.GetGroupMembersAsync(realmId, groupId, ct);
    public Task AddGroupNestingEdgeAsync(string realmId, string parentGroupId, string childGroupId, CancellationToken ct = default) => IdentityStoreInstance.AddGroupNestingEdgeAsync(realmId, parentGroupId, childGroupId, ct);
    public Task RemoveGroupNestingEdgeAsync(string realmId, string parentGroupId, string childGroupId, CancellationToken ct = default) => IdentityStoreInstance.RemoveGroupNestingEdgeAsync(realmId, parentGroupId, childGroupId, ct);
    public Task<IReadOnlyList<string>> GetChildGroupIdsAsync(string realmId, string parentGroupId, CancellationToken ct = default) => IdentityStoreInstance.GetChildGroupIdsAsync(realmId, parentGroupId, ct);
    public Task<IReadOnlyList<ScimGroupNestingEdge>> ListGroupNestingEdgesAsync(string realmId, CancellationToken ct = default) => IdentityStoreInstance.ListGroupNestingEdgesAsync(realmId, ct);

    public Task AddLockAsync(ScimLock lockEntry, CancellationToken ct = default) => IdentityStoreInstance.AddLockAsync(lockEntry, ct);
    public Task<bool> IsSubjectLockedAsync(string realmId, string userKey, CancellationToken ct = default) => IdentityStoreInstance.IsSubjectLockedAsync(realmId, userKey, ct);
    public Task<IReadOnlyList<ScimLock>> GetLocksAsync(string realmId, CancellationToken ct = default) => IdentityStoreInstance.GetLocksAsync(realmId, ct);
    public Task<ScimLockWindow> CountLocksSinceAsync(string realmId, IReadOnlyList<string> sources, DateTimeOffset sinceUtc, int cap, CancellationToken ct = default) => IdentityStoreInstance.CountLocksSinceAsync(realmId, sources, sinceUtc, cap, ct);
    public Task RemoveLockAsync(string realmId, string userKey, CancellationToken ct = default) => IdentityStoreInstance.RemoveLockAsync(realmId, userKey, ct);
    public Task<ScimRealmSyncState?> GetRealmSyncStateAsync(string realmId, CancellationToken ct = default) => IdentityStoreInstance.GetRealmSyncStateAsync(realmId, ct);
    public Task UpsertRealmSyncStateAsync(string realmId, DateTimeOffset lastContactAt, DateTimeOffset? lastWriteAt, CancellationToken ct = default) => IdentityStoreInstance.UpsertRealmSyncStateAsync(realmId, lastContactAt, lastWriteAt, ct);
    public Task<long> IncrementRealmDeprovisionEpochAsync(string realmId, CancellationToken ct = default) => IdentityStoreInstance.IncrementRealmDeprovisionEpochAsync(realmId, ct);
}
