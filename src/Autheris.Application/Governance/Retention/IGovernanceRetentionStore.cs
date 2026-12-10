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

    /// <summary>
    /// Deletes consents that reached a terminal state before <paramref name="cutoff"/>: revoked before it, or expired before it with the
    /// expiry recorded in the grant ledger (table grants; pattern grants have no expiry record). A consent whose Unity Catalog provisioning
    /// is not <c>REVOKED</c> is kept. Child rows cascade and the <c>REVOKED</c> provisioning feedback goes with the consent; grant records and
    /// consent events stay. Deletes at most <paramref name="batchSize"/> consents and returns their number.
    /// </summary>
    Task<int> PurgeTerminalConsentsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default);

    /// <summary>
    /// Deletes consent requests in a terminal status (<c>APPROVED</c>, <c>REJECTED</c>, <c>WITHDRAWN</c>, <c>EXPIRED</c>) last updated before
    /// <paramref name="cutoff"/> that no consent and no catalog visibility grant references and whose bundle has no open request. Approval
    /// steps cascade and the profile assignment items go with the request. Deletes at most <paramref name="batchSize"/> requests and returns
    /// their number.
    /// </summary>
    Task<int> PurgeTerminalConsentRequestsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default);
}
