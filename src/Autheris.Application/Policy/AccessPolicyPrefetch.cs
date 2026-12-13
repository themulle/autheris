namespace Autheris.Application.Policy;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Policy;
using Autheris.Domain.Model;

/// <summary>
/// The effective access policy (internal audience, protection baseline inputs), read once at <see cref="ReadAt"/> for a batch of
/// access decisions (<c>IAccessDecisionPoint.DecideManyAsync</c>) instead of once per decision. Like <see cref="ConsentBatchPrefetch"/>
/// it answers only within <see cref="ConsentBatchPrefetch.MaxAge"/> of <see cref="ReadAt"/>; any other decision reads the policy from the
/// provider as before. It lives for one batch only.
/// </summary>
public sealed class AccessPolicyPrefetch
{
    private readonly AccessPolicy _policy;

    private AccessPolicyPrefetch(DateTimeOffset readAt, AccessPolicy policy)
    {
        ReadAt = readAt;
        _policy = policy;
    }

    public DateTimeOffset ReadAt { get; }

    /// <summary>Reads the effective policy at <paramref name="readAt"/>.</summary>
    public static async Task<AccessPolicyPrefetch> LoadAsync(IAccessPolicySettingsProvider provider, DateTimeOffset readAt, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(provider);
        var policy = await provider.GetEffectiveAsync(ct).ConfigureAwait(false);
        return new AccessPolicyPrefetch(readAt, policy);
    }

    /// <summary>The prefetched policy when it is still fresh at <paramref name="now"/>.</summary>
    public bool TryGet(DateTimeOffset now, out AccessPolicy policy)
    {
        if (now >= ReadAt && now - ReadAt <= ConsentBatchPrefetch.MaxAge)
        {
            policy = _policy;
            return true;
        }

        policy = null!;
        return false;
    }
}
