namespace Autheris.Application.Identity.Services;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;

public interface IScimService
{
    Task<ScimUser?> GetUserAsync(string realmId, string userKey, CancellationToken ct = default);
    Task<ScimUser> CreateUserAsync(string realmId, ScimUser user, CancellationToken ct = default);
    Task<ScimUser?> UpdateUserAsync(string realmId, string userKey, ScimUser user, CancellationToken ct = default);
    Task<ScimUser?> PatchUserAsync(string realmId, string userKey, ScimPatchRequest patch, CancellationToken ct = default);
    Task<bool> DeleteUserAsync(string realmId, string userKey, CancellationToken ct = default);
    Task<ScimListResponse<ScimUser>> ListUsersAsync(string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default);

    Task<ScimGroup?> GetGroupAsync(string realmId, string groupId, CancellationToken ct = default);
    Task<ScimGroup> CreateGroupAsync(string realmId, ScimGroup group, CancellationToken ct = default);
    Task<ScimGroup?> UpdateGroupAsync(string realmId, string groupId, ScimGroup group, CancellationToken ct = default);
    Task<ScimGroup?> PatchGroupAsync(string realmId, string groupId, ScimPatchRequest patch, CancellationToken ct = default);
    Task<bool> DeleteGroupAsync(string realmId, string groupId, CancellationToken ct = default);
    Task<ScimListResponse<ScimGroup>> ListGroupsAsync(string realmId, int startIndex = 1, int count = 100, string? filter = null, CancellationToken ct = default);

    Task EnsureJitUserProvisionedAsync(string realmId, ResolvedIdentity identity, CancellationToken ct = default);
}
