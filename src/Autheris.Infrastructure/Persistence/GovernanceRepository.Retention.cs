namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Retention;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>Retention deletes of the catalog change feed and the manifest proposals (all tenants, batched, idempotent).</summary>
public partial class GovernanceRepository : IGovernanceRetentionStore
{
    // The newest change of every tenant is never deleted: the next change continues at MAX(seq) + 1, so the sequence never restarts.
    private const string PurgeCatalogChangesPg = @"DELETE FROM CATALOG_CHANGES
WHERE (tenant_id, seq) IN (
    SELECT c.tenant_id, c.seq FROM CATALOG_CHANGES c
    WHERE c.changed_at < @cutoff
      AND c.seq < (SELECT MAX(h.seq) FROM CATALOG_CHANGES h WHERE h.tenant_id = c.tenant_id)
    ORDER BY c.changed_at
    LIMIT @batch)";

    private const string PurgeCatalogChangesSs = @"WITH victims AS (
    SELECT TOP (@batch) c.tenant_id, c.seq FROM dbo.CATALOG_CHANGES c
    WHERE c.changed_at < @cutoff
      AND c.seq < (SELECT MAX(h.seq) FROM dbo.CATALOG_CHANGES h WHERE h.tenant_id = c.tenant_id)
    ORDER BY c.changed_at)
DELETE c FROM dbo.CATALOG_CHANGES c INNER JOIN victims v ON v.tenant_id = c.tenant_id AND v.seq = c.seq";

    // A removal tombstone whose change left the feed carries no information any more (a re-added object is a new upsert either way).
    private const string PurgeCatalogTombstonesPg = @"DELETE FROM CATALOG_OBJECT_VERSIONS
WHERE (tenant_id, object_id) IN (
    SELECT v.tenant_id, v.object_id FROM CATALOG_OBJECT_VERSIONS v
    WHERE v.removed = TRUE
      AND v.seq < (SELECT MIN(c.seq) FROM CATALOG_CHANGES c WHERE c.tenant_id = v.tenant_id)
    LIMIT @batch)";

    private const string PurgeCatalogTombstonesSs = @"WITH victims AS (
    SELECT TOP (@batch) v.tenant_id, v.object_id FROM dbo.CATALOG_OBJECT_VERSIONS v
    WHERE v.removed = 1
      AND v.seq < (SELECT MIN(c.seq) FROM dbo.CATALOG_CHANGES c WHERE c.tenant_id = v.tenant_id))
DELETE v FROM dbo.CATALOG_OBJECT_VERSIONS v INNER JOIN victims x ON x.tenant_id = v.tenant_id AND x.object_id = v.object_id";

    private const string PurgeManifestProposalsPg = @"DELETE FROM governance_manifest_proposals
WHERE id IN (SELECT p.id FROM governance_manifest_proposals p WHERE p.expires_at < @cutoff ORDER BY p.expires_at LIMIT @batch)";

    private const string PurgeManifestProposalsSs = @"WITH victims AS (
    SELECT TOP (@batch) p.id FROM dbo.GOVERNANCE_MANIFEST_PROPOSALS p WHERE p.expires_at < @cutoff ORDER BY p.expires_at)
DELETE p FROM dbo.GOVERNANCE_MANIFEST_PROPOSALS p INNER JOIN victims v ON v.id = p.id";

    public async Task<int> PurgeCatalogChangesAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
    {
        var sqlServer = _dialect is SqlServerGovernanceDialect;
        var changes = await ExecutePurgeAsync(sqlServer ? PurgeCatalogChangesSs : PurgeCatalogChangesPg, cutoff, batchSize, withCutoff: true, ct).ConfigureAwait(false);
        var tombstones = await ExecutePurgeAsync(sqlServer ? PurgeCatalogTombstonesSs : PurgeCatalogTombstonesPg, cutoff, batchSize, withCutoff: false, ct).ConfigureAwait(false);
        return changes + tombstones;
    }

    public Task<int> PurgeManifestProposalsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default) =>
        ExecutePurgeAsync(_dialect is SqlServerGovernanceDialect ? PurgeManifestProposalsSs : PurgeManifestProposalsPg, cutoff, batchSize, withCutoff: true, ct);

    private async Task<int> ExecutePurgeAsync(string sql, DateTimeOffset cutoff, int batchSize, bool withCutoff, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(batchSize, 1);
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        if (withCutoff)
        {
            cmd.AddBound("@cutoff", cutoff.ToUniversalTime(), DbType.DateTimeOffset);
        }

        cmd.AddBound("@batch", batchSize, DbType.Int32);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
