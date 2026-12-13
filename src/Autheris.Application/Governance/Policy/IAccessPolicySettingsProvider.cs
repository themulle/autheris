using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Application.Governance.Policy;

public enum AccessPolicyUpdateStatus { Updated = 0, Conflict = 1, Invalid = 2 }

public sealed record AccessPolicyUpdateResult(
    AccessPolicyUpdateStatus Status,
    AccessPolicy? Policy = null,
    string? ErrorCode = null,
    string? ErrorMessage = null);

/// <summary>Resolves the deployment-clamped access policy and applies audited updates.</summary>
public interface IAccessPolicySettingsProvider
{
    Task<AccessPolicy> GetEffectiveAsync(CancellationToken ct = default);
    Task<AccessPolicyUpdateResult> UpdateAsync(AccessPolicyUpdate update, int expectedVersion, Sid actor, bool dryRun = false, CancellationToken ct = default);
}
