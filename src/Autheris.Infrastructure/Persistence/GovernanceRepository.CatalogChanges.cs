namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.External;
using Autheris.Infrastructure.Persistence.Dialects;

public partial class GovernanceRepository : ICatalogChangeStore
{
    public async Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(
        CancellationToken ct = default)
    {
        const string selectSql = @"SELECT object_id, content_hash, seq, removed
FROM CATALOG_OBJECT_VERSIONS";

        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = selectSql;

        var rows = new Dictionary<string, CatalogObjectVersionRow>(StringComparer.OrdinalIgnoreCase);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var objectId = reader.GetString(0);
            var contentHash = reader.GetString(1).Trim();
            var seq = Convert.ToInt64(reader.GetValue(2), CultureInfo.InvariantCulture);
            var removed = Convert.ToBoolean(reader.GetValue(3), CultureInfo.InvariantCulture);
            rows[objectId] = new CatalogObjectVersionRow(objectId, contentHash, seq, removed);
        }

        return rows;
    }

    public async Task<long> ApplyVersionChangesAsync(
        IReadOnlyList<CatalogVersionUpsert> upserts,
        DateTimeOffset changedAt,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(upserts);

        if (upserts.Count == 0)
        {
            return 0;
        }

        const string maxSeqSql = @"SELECT COALESCE(MAX(seq), 0)
FROM CATALOG_CHANGES";

        const string insertChangeSql = @"INSERT INTO CATALOG_CHANGES (seq, object_id, kind, changed_at)
VALUES (@seq, @objectId, @kind, @changedAt)";

        const string updateVersionSql = @"UPDATE CATALOG_OBJECT_VERSIONS
SET content_hash = @contentHash, seq = @seq, removed = @removed
WHERE object_id = @objectId";

        const string insertVersionSql = @"INSERT INTO CATALOG_OBJECT_VERSIONS (object_id, content_hash, seq, removed)
VALUES (@objectId, @contentHash, @seq, @removed)";

        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            // Replicas indexing the catalog would otherwise read the same MAX(seq) and collide on the primary key.
            await AcquireTenantSequenceLockAsync(conn, tx, "catalog-changes", _dialect is PostgreSqlGovernanceDialect, ct).ConfigureAwait(false);

            long currentSeq;
            await using (var maxCmd = conn.CreateCommand())
            {
                maxCmd.Transaction = tx;
                maxCmd.CommandText = maxSeqSql;
                var raw = await maxCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
                currentSeq = Convert.ToInt64(raw ?? 0L, CultureInfo.InvariantCulture);
            }

            foreach (var item in upserts)
            {
                currentSeq++;
                var kind = item.Removed ? "REMOVED" : "UPSERT";

                await using (var insChange = conn.CreateCommand())
                {
                    insChange.Transaction = tx;
                    insChange.CommandText = insertChangeSql;
                    insChange.AddBound("@seq", currentSeq, DbType.Int64);
                    insChange.AddBound("@objectId", item.ObjectId);
                    insChange.AddBound("@kind", kind);
                    insChange.AddBound("@changedAt", changedAt, DbType.DateTimeOffset);
                    await insChange.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }

                int updated;
                await using (var updVer = conn.CreateCommand())
                {
                    updVer.Transaction = tx;
                    updVer.CommandText = updateVersionSql;
                    updVer.AddBound("@contentHash", item.ContentHash);
                    updVer.AddBound("@seq", currentSeq, DbType.Int64);
                    updVer.AddBound("@removed", item.Removed, DbType.Boolean);
                    updVer.AddBound("@objectId", item.ObjectId);
                    updated = await updVer.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }

                if (updated == 0)
                {
                    await using var insVer = conn.CreateCommand();
                    insVer.Transaction = tx;
                    insVer.CommandText = insertVersionSql;
                    insVer.AddBound("@objectId", item.ObjectId);
                    insVer.AddBound("@contentHash", item.ContentHash);
                    insVer.AddBound("@seq", currentSeq, DbType.Int64);
                    insVer.AddBound("@removed", item.Removed, DbType.Boolean);
                    await insVer.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }
            }

            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return currentSeq;
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(
        long sinceSeq,
        int limit,
        CancellationToken ct = default)
    {
        int clampedLimit = Math.Clamp(limit, 1, 500);
        long normalizedSince = Math.Max(0L, sinceSeq);

        const string selectPgSql = @"SELECT object_id, kind, seq, changed_at
FROM CATALOG_CHANGES
WHERE seq > @sinceSeq
ORDER BY seq ASC
LIMIT @limit";

        const string selectSqlServerSql = @"SELECT TOP (@limit) object_id, kind, seq, changed_at
FROM CATALOG_CHANGES
WHERE seq > @sinceSeq
ORDER BY seq ASC";

        // One statement, no separate MIN(seq) read: the expiry decision and the page come from the same snapshot, so a retention purge that
        // commits in between can never make a page silently skip changes. The sequence is dense (MAX + 1 under the sequence lock) and the purge
        // keeps the newest change, so a gap before the first row of a page can only be a purge, and a cursor at or beyond the
        // head reads an empty page (never expired).
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = _dialect is SqlServerGovernanceDialect ? selectSqlServerSql : selectPgSql;
        cmd.AddBound("@sinceSeq", normalizedSince, DbType.Int64);
        cmd.AddBound("@limit", clampedLimit, DbType.Int32);

        var items = new List<CatalogChangeRecord>();
        long nextSince = normalizedSince;
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var objectId = reader.GetString(0);
            var kind = reader.GetString(1);
            var seq = Convert.ToInt64(reader.GetValue(2), CultureInfo.InvariantCulture);
            var changedAt = ReadCatalogChangeTimestamp(reader, 3);
            items.Add(new CatalogChangeRecord(objectId, kind, seq, changedAt));
            if (seq > nextSince)
            {
                nextSince = seq;
            }
        }

        var expired = normalizedSince > 0 && items.Count > 0 && items[0].Seq > normalizedSince + 1;
        return new CatalogChangesFeedResult(items, nextSince, expired);
    }

    private static DateTimeOffset ReadCatalogChangeTimestamp(DbDataReader reader, int ordinal) =>
        UtcTimestamp.FromScalar(reader.GetValue(ordinal)) ?? throw new InvalidOperationException("A required timestamp column was NULL.");
}
