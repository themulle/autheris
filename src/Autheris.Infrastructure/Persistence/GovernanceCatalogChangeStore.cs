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
SET content_hash = @contentHash, seq = @seq, removed = @removed
WHERE object_id = @objectId";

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
        await using var cmd = conn.CreateGovernanceCommand(null, SelectObjectVersionsSql);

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

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            // Replicas indexing the catalog would otherwise read the same MAX(seq) and collide on the primary key.
            await GovernanceRepository.AcquireTenantSequenceLockAsync(
                conn, tx, "catalog-changes", _session.Dialect is PostgreSqlGovernanceDialect, ct).ConfigureAwait(false);

            long currentSeq;
            await using (var maxCmd = conn.CreateGovernanceCommand(tx, MaxChangeSeqSql))
            {
                var raw = await maxCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
                currentSeq = Convert.ToInt64(raw ?? 0L, CultureInfo.InvariantCulture);
            }

            foreach (var item in upserts)
            {
                currentSeq++;
                var kind = item.Removed ? "REMOVED" : "UPSERT";

                await using (var insChange = conn.CreateGovernanceCommand(tx, InsertChangeSql))
                {
                    insChange.AddBound("@seq", currentSeq, DbType.Int64);
                    insChange.AddBound("@objectId", item.ObjectId);
                    insChange.AddBound("@kind", kind);
                    insChange.AddBound("@changedAt", changedAt, DbType.DateTimeOffset);
                    await insChange.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }

                int updated;
                await using (var updVer = conn.CreateGovernanceCommand(tx, UpdateObjectVersionSql))
                {
                    updVer.AddBound("@contentHash", item.ContentHash);
                    updVer.AddBound("@seq", currentSeq, DbType.Int64);
                    updVer.AddBound("@removed", item.Removed, DbType.Boolean);
                    updVer.AddBound("@objectId", item.ObjectId);
                    updated = await updVer.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }

                if (updated == 0)
                {
                    await using var insVer = conn.CreateGovernanceCommand(tx, InsertObjectVersionSql);
                    insVer.AddBound("@objectId", item.ObjectId);
                    insVer.AddBound("@contentHash", item.ContentHash);
                    insVer.AddBound("@seq", currentSeq, DbType.Int64);
                    insVer.AddBound("@removed", item.Removed, DbType.Boolean);
                    await insVer.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }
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
