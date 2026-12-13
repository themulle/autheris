using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Application.Common.Interfaces;

public enum AccessPolicyWriteStatus { Created = 0, Updated = 1, Conflict = 2 }

public sealed record AccessPolicyWriteResult(
    AccessPolicyWriteStatus Status,
    StoredAccessPolicy? Stored = null)
{
    public bool Succeeded => Status is AccessPolicyWriteStatus.Created or AccessPolicyWriteStatus.Updated;
}

/// <summary>Persistence for the access policy overrides of the governance domain (<c>access_policy_settings</c>).</summary>
public interface IAccessPolicySettingsRepository
{
    Task<StoredAccessPolicy?> GetAsync(CancellationToken ct = default);
    Task<AccessPolicyWriteResult> UpsertAsync(AccessPolicyUpdate settings, int expectedVersion, Sid actor, CancellationToken ct = default);
    Task<bool> DeleteIfVersionAsync(int expectedVersion, CancellationToken ct = default);
}
