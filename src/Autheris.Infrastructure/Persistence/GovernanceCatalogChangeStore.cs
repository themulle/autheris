namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.External;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Standalone store implementing <see cref="ICatalogChangeStore"/> over <see cref="IGovernanceDbSession"/> (#1856).
/// </summary>
public sealed class GovernanceCatalogChangeStore(IGovernanceDbSession session) : ICatalogChangeStore
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    private const string SelectObjectVersionsSql = @"SELECT object_id, content_hash, seq, removed
FROM CATALOG_OBJECT_VERSIONS";

    private const string MaxChangeSeqSql = @"SELECT COALESCE(MAX(seq), 0)
FROM CATALOG_CHANGES";

    private const string InsertChangeSql = @"INSERT INTO CATALOG_CHANGES (seq, object_id, kind, changed_at)
VALUES (@seq, @objectId, @kind, @changedAt)";

    private const string UpdateObjectVersionSql = @"UPDATE CATALOG_OBJECT_VERSIONS
SET object_id = @objectId, content_hash = @contentHash, seq = @seq, removed = @removed
WHERE object_id = @storedId";

    private const string DeleteObjectVersionSql = @"DELETE FROM CATALOG_OBJECT_VERSIONS
WHERE object_id = @storedId";

    private const string InsertObjectVersionSql = @"INSERT INTO CATALOG_OBJECT_VERSIONS (object_id, content_hash, seq, removed)
VALUES (@objectId, @contentHash, @seq, @removed)";

    private const string SelectChangesPgSql = @"SELECT object_id, kind, seq, changed_at
FROM CATALOG_CHANGES
WHERE seq > @sinceSeq
ORDER BY seq ASC
LIMIT @limit";

    private const string SelectChangesSqlServerSql = @"SELECT TOP (@limit) object_id, kind, seq, changed_at
FROM CATALOG_CHANGES
WHERE seq > @sinceSeq
ORDER BY seq ASC";

    public async Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(
        CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return (await ReadVersionsAsync(conn, null, ct).ConfigureAwait(false)).ToDictionary(
            static kv => kv.Key,
            static kv => kv.Value[0] with { HasDuplicates = kv.Value.Count > 1 },
            StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The stored rows per object id without regard to case, the highest sequence first. PostgreSQL (and a case-sensitive SQL Server
    /// collation) can hold several rows for one object whose name was stored in different spellings.
    /// </summary>
    private static async Task<Dictionary<string, List<CatalogObjectVersionRow>>> ReadVersionsAsync(DbConnection conn, DbTransaction? tx, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, SelectObjectVersionsSql);
        var rows = new List<CatalogObjectVersionRow>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new CatalogObjectVersionRow(
                reader.GetString(0),
                reader.GetString(1).Trim(),
                Convert.ToInt64(reader.GetValue(2), CultureInfo.InvariantCulture),
                Convert.ToBoolean(reader.GetValue(3), CultureInfo.InvariantCulture)));
        }

        return rows
            .GroupBy(static r => r.ObjectId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                static g => g.Key,
                static g => g.OrderByDescending(static r => r.Seq).ThenBy(static r => r.ObjectId, StringComparer.Ordinal).ToList(),
                StringComparer.OrdinalIgnoreCase);
    }

    public async Task<long> ApplyVersionChangesAsync(
        IReadOnlyList<CatalogVersionUpsert> upserts,
        DateTimeOffset changedAt,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(upserts);

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            // Replicas indexing the catalog would otherwise read the same MAX(seq) and collide on the primary key.
            await GovernanceConsentEventOutbox.AcquireTenantSequenceLockAsync(
                conn, tx, "catalog-changes", _session.Dialect.Select(true, false), ct).ConfigureAwait(false);

            long currentSeq;
            await using (var maxCmd = conn.CreateGovernanceCommand(tx, MaxChangeSeqSql))
            {
                var raw = await maxCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
                currentSeq = Convert.ToInt64(raw ?? 0L, CultureInfo.InvariantCulture);
            }

            // Read again under the lock: another replica may have recorded the same sweep in the meantime.
            var versions = await ReadVersionsAsync(conn, tx, ct).ConfigureAwait(false);
            foreach (var duplicate in versions.Values.Where(static v => v.Count > 1))
            {
                foreach (var row in duplicate.Skip(1))
                {
                    await using var delete = conn.CreateGovernanceCommand(tx, DeleteObjectVersionSql);
                    delete.AddBound("@storedId", row.ObjectId);
                    await delete.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }

                duplicate.RemoveRange(1, duplicate.Count - 1);
            }

            foreach (var item in upserts)
            {
                var stored = versions.TryGetValue(item.ObjectId, out var current) ? current[0] : null;
                if (stored is not null && stored.Removed == item.Removed && string.Equals(stored.ContentHash, item.ContentHash, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                currentSeq++;
                await using (var insChange = conn.CreateGovernanceCommand(tx, InsertChangeSql))
                {
                    insChange.AddBound("@seq", currentSeq, DbType.Int64);
                    insChange.AddBound("@objectId", item.ObjectId);
                    insChange.AddBound("@kind", item.Removed ? "REMOVED" : "UPSERT");
                    insChange.AddBound("@changedAt", changedAt, DbType.DateTimeOffset);
                    await insChange.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }

                // The update runs for an unknown id as well: a collation can treat two ids as equal that differ in more than case.
                var next = new CatalogObjectVersionRow(item.ObjectId, item.ContentHash, currentSeq, item.Removed);
                if (await WriteVersionAsync(conn, tx, UpdateObjectVersionSql, next, stored?.ObjectId ?? item.ObjectId, ct).ConfigureAwait(false) == 0)
                {
                    await WriteVersionAsync(conn, tx, InsertObjectVersionSql, next, storedId: null, ct).ConfigureAwait(false);
                }

                versions[item.ObjectId] = [next];
            }

            await _session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return currentSeq;
        }
        catch
        {
            await _session.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<int> WriteVersionAsync(
        DbConnection conn, DbTransaction tx, string sql, CatalogObjectVersionRow row, string? storedId, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, sql);
        cmd.AddBound("@objectId", row.ObjectId);
        cmd.AddBound("@contentHash", row.ContentHash);
        cmd.AddBound("@seq", row.Seq, DbType.Int64);
        cmd.AddBound("@removed", row.Removed, DbType.Boolean);
        if (storedId is not null)
        {
            cmd.AddBound("@storedId", storedId);
        }

        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(
        long sinceSeq,
        int limit,
        CancellationToken ct = default)
    {
        int clampedLimit = Math.Clamp(limit, 1, 500);
        long normalizedSince = Math.Max(0L, sinceSeq);

        // One statement, no separate MIN(seq) read: the expiry decision and the page come from the same snapshot, so a retention purge that
        // commits in between can never make a page silently skip changes. The sequence is dense (MAX + 1 under the sequence lock) and the purge
        // keeps the newest change, so a gap before the first row of a page can only be a purge, and a cursor at or beyond the
        // head reads an empty page (never expired).
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        var sql = _session.Dialect.Select(SelectChangesPgSql, SelectChangesSqlServerSql);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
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
