using Autheris.Domain.Common;

namespace Autheris.Application.Governance.Caching;

/// <summary>Reads and monotonically advances the governance epoch counter in durable storage.</summary>
public interface IGovernanceEpochStore
{
    Task<long> GetEpochAsync(CancellationToken ct = default);
    Task<long> BumpEpochAsync(CancellationToken ct = default);
}
