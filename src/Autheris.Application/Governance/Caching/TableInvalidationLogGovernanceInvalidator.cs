using Autheris.Application.Common.Interfaces;

namespace Autheris.Application.Governance.Caching;

/// <summary>
/// Records every governance change event of every node as an invalidation of all tables in the node-local policy invalidation log.
/// The caches stamped with that log (WebSQL result cache, WebSQL materializations, catalog access views) thereby see tenant-wide
/// governance writes on every replica, including the ones that publish neither a table epoch, a catalog version, a governance epoch
/// nor an access-profile event. The writer node already does this in <see cref="GovernanceWriteInvalidator.InvalidateWideAsync"/>.
/// The log is node-local and not tenant-scoped, so this costs one log append per event and node and never a Redis round trip.
/// Without an epoch service there is no log and nothing to do.
/// </summary>
public sealed class TableInvalidationLogGovernanceInvalidator(IEpochValidationService? epochs) : IGovernanceCacheInvalidator
{
    public void InvalidateTenant(string tenantId) => epochs?.InvalidateAllTables();

    public void InvalidateAll() => epochs?.InvalidateAllTables();
}
