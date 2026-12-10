namespace Autheris.Application.Governance.Retention;

using System;
using System.Threading;
using System.Threading.Tasks;

/// <summary>Retention deletes of governance history tables without a purge of their own (all tenants, batched).</summary>
public interface IGovernanceRetentionStore
{
    /// <summary>
    /// Deletes catalog changes older than <paramref name="cutoff"/>, always keeping the newest change of every tenant (the next change continues
    /// at <c>MAX(seq) + 1</c>), and the removal tombstones of <c>CATALOG_OBJECT_VERSIONS</c> whose change is no longer in the feed.
    /// Deletes at most <paramref name="batchSize"/> rows per table and returns the number of deleted rows.
    /// </summary>
    Task<int> PurgeCatalogChangesAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default);

    /// <summary>Deletes manifest proposals whose lifetime ended before <paramref name="cutoff"/> (any status), at most <paramref name="batchSize"/>.</summary>
    Task<int> PurgeManifestProposalsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default);
}
