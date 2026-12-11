namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Retention;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>Retention deletes of the catalog change feed, the manifest proposals and the terminal consents and consent requests (all tenants, batched, idempotent).</summary>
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

    // Terminal consent: revoked before the cutoff, or expired before it with the expiry in the grant ledger (the expiry sweep covers table
    // grants only); a consent with Unity Catalog privileges that are not confirmed revoked is never a candidate. The outer predicate is
    // re-checked on the row the delete locks, so a consent renewed after the candidate read is not deleted. The REVOKED provisioning
    // feedback leaves with its consent (same tenant), in the same statement.
    private const string PurgeTerminalConsentsPg = @"WITH victims AS (
    DELETE FROM CONSENTS c
    WHERE c.id IN (
        SELECT c.id FROM CONSENTS c
        WHERE ((c.is_revoked <> 0 AND COALESCE(c.revoked_at, c.valid_to) < @cutoff)
            OR (c.is_revoked = 0 AND c.valid_to < @cutoff
                AND (c.table_id IS NULL OR EXISTS (SELECT 1 FROM GRANT_RECORDS gr
                    WHERE gr.tenant_id = c.tenant_id AND gr.consent_id = c.id AND gr.record_type = 'EXPIRED'))))
          AND NOT EXISTS (SELECT 1 FROM UC_GRANT_PROVISIONING p WHERE p.tenant_id = c.tenant_id AND p.consent_id = c.id AND p.state <> 'REVOKED')
        ORDER BY c.valid_to
        LIMIT @batch)
      AND ((c.is_revoked <> 0 AND COALESCE(c.revoked_at, c.valid_to) < @cutoff) OR (c.is_revoked = 0 AND c.valid_to < @cutoff))
    RETURNING c.id, c.tenant_id),
feedback AS (
    DELETE FROM UC_GRANT_PROVISIONING p USING victims v WHERE p.tenant_id = v.tenant_id AND p.consent_id = v.id RETURNING 1)
SELECT COUNT(*) FROM victims";

    private const string PurgeTerminalConsentsSs = @"SET NOCOUNT ON;
DECLARE @victims TABLE (id NVARCHAR(128) NOT NULL, tenant_id NVARCHAR(128) NOT NULL);
WITH candidates AS (
    SELECT TOP (@batch) c.id FROM dbo.CONSENTS c
    WHERE ((c.is_revoked <> 0 AND COALESCE(c.revoked_at, c.valid_to) < @cutoff)
            OR (c.is_revoked = 0 AND c.valid_to < @cutoff
                AND (c.table_id IS NULL OR EXISTS (SELECT 1 FROM GRANT_RECORDS gr
                    WHERE gr.tenant_id = c.tenant_id AND gr.consent_id = c.id AND gr.record_type = 'EXPIRED'))))
          AND NOT EXISTS (SELECT 1 FROM UC_GRANT_PROVISIONING p WHERE p.tenant_id = c.tenant_id AND p.consent_id = c.id AND p.state <> 'REVOKED')
    ORDER BY c.valid_to)
DELETE c OUTPUT deleted.id, deleted.tenant_id INTO @victims
FROM dbo.CONSENTS c INNER JOIN candidates x ON x.id = c.id
WHERE ((c.is_revoked <> 0 AND COALESCE(c.revoked_at, c.valid_to) < @cutoff) OR (c.is_revoked = 0 AND c.valid_to < @cutoff));
DELETE p FROM dbo.UC_GRANT_PROVISIONING p INNER JOIN @victims v ON v.tenant_id = p.tenant_id AND v.id = p.consent_id;
SELECT COUNT(*) FROM @victims;";

    // Decided request: a terminal status, last updated before the cutoff, and nothing points at it any more: no consent (any tenant), no
    // catalog visibility grant, no open request of its bundle. Its profile assignment items (same tenant) leave with it.
    private const string PurgeTerminalRequestsPg = @"WITH victims AS (
    DELETE FROM CONSENT_REQUESTS r
    WHERE r.id IN (
        SELECT r.id FROM CONSENT_REQUESTS r
        WHERE r.status IN ('APPROVED', 'REJECTED', 'WITHDRAWN', 'EXPIRED') AND r.updated_at < @cutoff
          AND NOT EXISTS (SELECT 1 FROM CONSENTS c WHERE c.consent_request_id = r.id)
          AND NOT EXISTS (SELECT 1 FROM CATALOG_VISIBILITY_GRANTS g WHERE g.request_id = r.id)
          AND (r.bundle_id IS NULL OR NOT EXISTS (SELECT 1 FROM CONSENT_REQUESTS b
              WHERE b.tenant_id = r.tenant_id AND b.bundle_id = r.bundle_id AND b.status NOT IN ('APPROVED', 'REJECTED', 'WITHDRAWN', 'EXPIRED')))
        ORDER BY r.updated_at
        LIMIT @batch)
      AND r.status IN ('APPROVED', 'REJECTED', 'WITHDRAWN', 'EXPIRED') AND r.updated_at < @cutoff
    RETURNING r.id, r.tenant_id),
items AS (
    DELETE FROM PROFILE_ASSIGNMENT_ITEMS i USING victims v WHERE i.tenant_id = v.tenant_id AND i.request_id = v.id RETURNING 1)
SELECT COUNT(*) FROM victims";

    private const string PurgeTerminalRequestsSs = @"SET NOCOUNT ON;
DECLARE @victims TABLE (id NVARCHAR(128) NOT NULL, tenant_id NVARCHAR(128) NOT NULL);
WITH candidates AS (
    SELECT TOP (@batch) r.id FROM dbo.CONSENT_REQUESTS r
    WHERE r.status IN ('APPROVED', 'REJECTED', 'WITHDRAWN', 'EXPIRED') AND r.updated_at < @cutoff
          AND NOT EXISTS (SELECT 1 FROM CONSENTS c WHERE c.consent_request_id = r.id)
          AND NOT EXISTS (SELECT 1 FROM CATALOG_VISIBILITY_GRANTS g WHERE g.request_id = r.id)
          AND (r.bundle_id IS NULL OR NOT EXISTS (SELECT 1 FROM CONSENT_REQUESTS b
              WHERE b.tenant_id = r.tenant_id AND b.bundle_id = r.bundle_id AND b.status NOT IN ('APPROVED', 'REJECTED', 'WITHDRAWN', 'EXPIRED')))
    ORDER BY r.updated_at)
DELETE r OUTPUT deleted.id, deleted.tenant_id INTO @victims
FROM dbo.CONSENT_REQUESTS r INNER JOIN candidates x ON x.id = r.id
WHERE r.status IN ('APPROVED', 'REJECTED', 'WITHDRAWN', 'EXPIRED') AND r.updated_at < @cutoff;
DELETE i FROM dbo.PROFILE_ASSIGNMENT_ITEMS i INNER JOIN @victims v ON v.tenant_id = i.tenant_id AND v.id = i.request_id;
SELECT COUNT(*) FROM @victims;";

    public async Task<int> PurgeCatalogChangesAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
    {
        var sqlServer = _dialect is SqlServerGovernanceDialect;
        var changes = await ExecutePurgeAsync(sqlServer ? PurgeCatalogChangesSs : PurgeCatalogChangesPg, cutoff, batchSize, withCutoff: true, ct).ConfigureAwait(false);
        var tombstones = await ExecutePurgeAsync(sqlServer ? PurgeCatalogTombstonesSs : PurgeCatalogTombstonesPg, cutoff, batchSize, withCutoff: false, ct).ConfigureAwait(false);
        return changes + tombstones;
    }

    public Task<int> PurgeManifestProposalsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default) =>
        ExecutePurgeAsync(_dialect is SqlServerGovernanceDialect ? PurgeManifestProposalsSs : PurgeManifestProposalsPg, cutoff, batchSize, withCutoff: true, ct);

    public Task<int> PurgeTerminalConsentsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default) =>
        ExecuteCountedPurgeAsync(_dialect is SqlServerGovernanceDialect ? PurgeTerminalConsentsSs : PurgeTerminalConsentsPg, cutoff, batchSize, ct);

    public Task<int> PurgeTerminalConsentRequestsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default) =>
        ExecuteCountedPurgeAsync(_dialect is SqlServerGovernanceDialect ? PurgeTerminalRequestsSs : PurgeTerminalRequestsPg, cutoff, batchSize, ct);

    /// <summary>Runs a purge that deletes parent rows and their non-FK children in one transaction and returns the deleted parent count.</summary>
    private async Task<int> ExecuteCountedPurgeAsync(string sql, DateTimeOffset cutoff, int batchSize, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(batchSize, 1);
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            int deleted;
            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = sql;
                cmd.AddBound("@cutoff", cutoff.ToUniversalTime(), DbType.DateTimeOffset);
                cmd.AddBound("@batch", batchSize, DbType.Int32);
                var value = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
                deleted = value is null or DBNull ? 0 : Convert.ToInt32(value, CultureInfo.InvariantCulture);
            }

            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return deleted;
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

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
