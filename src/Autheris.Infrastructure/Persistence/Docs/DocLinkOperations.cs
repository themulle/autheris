namespace Autheris.Infrastructure.Persistence.Docs;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Docs.Interfaces;
using Autheris.Domain.Model;

/// <summary>Doc-link persistence over the governance database session.</summary>
internal static class DocLinkOperations
{
    private const string Columns = "link_id, source_kind, app_id, category, doc_id, target_kind, target_domain, target_schema, target_name, target_column, created_by, created_at_utc";
    private const string SourceWhere = "source_kind = @source_kind AND app_id = @app_id AND category = @category AND doc_id = @doc_id";

    internal const string InsertSql = "INSERT INTO DOC_LINKS (" + Columns + ", link_digest) VALUES (@link_id, @source_kind, @app_id, @category, @doc_id, @target_kind, @target_domain, @target_schema, @target_name, @target_column, @created_by, @created_at_utc, @link_digest)";
    internal const string DeleteSourceSql = "DELETE FROM DOC_LINKS WHERE " + SourceWhere;
    internal const string ListSourceSql = "SELECT " + Columns + " FROM DOC_LINKS WHERE " + SourceWhere + " ORDER BY target_domain, target_schema, target_name, target_column, link_id";
    private const string DeleteDeletedDocWhere = "DELETE FROM DOC_LINKS WHERE source_kind = 'DOCUMENT' AND app_id = @app_id AND category = @category AND doc_id = @doc_id AND NOT EXISTS (SELECT 1 FROM ";
    private const string ActiveCounterpartWhere = " d WHERE d.app_id = @app_id AND d.category = @category AND d.doc_id = @doc_id AND d.deleted_at IS NULL)";
    internal const string DeleteDeletedOfficialDocSql = DeleteDeletedDocWhere + "DOC_TENANT_DOCUMENTS" + ActiveCounterpartWhere;
    internal const string DeleteDeletedUserDocSql = DeleteDeletedDocWhere + "DOC_OFFICIAL_DOCUMENTS" + ActiveCounterpartWhere;

    public static async Task<IReadOnlyList<DocLinkRecord>> ListForTargetsAsync(IGovernanceDbSession repo, IReadOnlyList<DocLinkTarget> targets, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(targets);
        if (targets.Count == 0) return [];
        if (targets.Count > DocLinkLimits.MaxTargetsPerSource) throw new ArgumentException("Too many link targets.", nameof(targets));
        var sql = new StringBuilder("SELECT ").Append(Columns).Append(" FROM DOC_LINKS WHERE (");
        for (var i = 0; i < targets.Count; i++)
        {
            if (i > 0) sql.Append(" OR ");
            sql.Append($"(target_domain = @d{i} AND target_schema = @s{i} AND target_name = @n{i})");
        }

        sql.Append(") ORDER BY target_domain, target_schema, target_name, target_column, link_id");
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql.ToString());
        for (var i = 0; i < targets.Count; i++)
        {
            cmd.AddBound($"@d{i}", targets[i].Domain);
            cmd.AddBound($"@s{i}", targets[i].Schema);
            cmd.AddBound($"@n{i}", targets[i].Name);
        }

        return await ReadAsync(repo, cmd, "Governance.DocLinks.ListForTargets", ct).ConfigureAwait(false);
    }

    public static async Task<IReadOnlyList<DocLinkRecord>> ListForSourceAsync(IGovernanceDbSession repo, DocLinkSource source, CancellationToken ct)
    {
        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, ListSourceSql);
        BindSource(cmd, source);
        return await ReadAsync(repo, cmd, "Governance.DocLinks.ListForSource", ct).ConfigureAwait(false);
    }

    public static Task ReplaceForSourceAsync(IGovernanceDbSession repo, DocLinkSource source, IReadOnlyList<DocLinkTarget> targets, string actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(targets);
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        var distinct = targets.Distinct().ToList();
        if (distinct.Count > DocLinkLimits.MaxTargetsPerSource) throw new ArgumentException("Too many link targets.", nameof(targets));
        var now = TimeProvider.System.GetUtcNow();
        return DocumentStoreOperations.RunInTxAsync(repo, async (conn, tx) =>
        {
            await DeleteSourceAsync(repo, conn, tx, source, ct).ConfigureAwait(false);
            foreach (var t in distinct)
            {
                await using var cmd = conn.CreateGovernanceCommand(tx, InsertSql);
                BindSource(cmd, source);
                cmd.AddBound("@link_id", Guid.NewGuid(), DbType.Guid);
                cmd.AddBound("@target_kind", PersistedVocabularies.DocLinkTargetKind.ToStored(t.Kind));
                cmd.AddBound("@target_domain", t.Domain);
                cmd.AddBound("@target_schema", t.Schema);
                cmd.AddBound("@target_name", t.Name);
                cmd.AddBound("@target_column", t.Column ?? string.Empty);
                cmd.AddBound("@link_digest", ComputeKeyHash(source, t), DbType.Binary);
                cmd.AddBound("@created_by", actor);
                cmd.AddBound("@created_at_utc", now, DbType.DateTimeOffset);
                await repo.ExecuteNonQueryAsync(cmd, "Governance.DocLinks.Insert", ct).ConfigureAwait(false);
            }

            return (true, 0);
        }, ct);
    }

    public static Task<int> DeleteForSourceAsync(IGovernanceDbSession repo, DocLinkSource source, CancellationToken ct)
    {
        return DocumentStoreOperations.RunInTxAsync(repo, async (conn, tx) => (true, await DeleteSourceAsync(repo, conn, tx, source, ct).ConfigureAwait(false)), ct);
    }

    /// <summary>
    /// Removes the links of a just-deleted document in the delete transaction. A link source names a document by application,
    /// category and id only, so the links stay while the document of the other kind (official or user-authored) with the same key is active.
    /// </summary>
    public static async Task DeleteForDeletedDocumentAsync(IGovernanceDbSession repo, DbConnection conn, DbTransaction tx, DocKey key, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, key.IsUserContent ? DeleteDeletedUserDocSql : DeleteDeletedOfficialDocSql);
        cmd.AddBound("@app_id", key.AppId);
        cmd.AddBound("@category", PersistedVocabularies.DocCategory.ToStored(key.Category));
        cmd.AddBound("@doc_id", key.DocId);
        await repo.ExecuteNonQueryAsync(cmd, "Governance.DocLinks.DeleteForDocument", ct).ConfigureAwait(false);
    }

    private static async Task<int> DeleteSourceAsync(IGovernanceDbSession repo, DbConnection conn, DbTransaction tx, DocLinkSource source, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, DeleteSourceSql);
        BindSource(cmd, source);
        return await repo.ExecuteNonQueryAsync(cmd, "Governance.DocLinks.DeleteSource", ct).ConfigureAwait(false);
    }

    private static async Task<IReadOnlyList<DocLinkRecord>> ReadAsync(IGovernanceDbSession repo, DbCommand cmd, string id, CancellationToken ct)
    {
        var rows = new List<DocLinkRecord>();
        await using var r = await repo.ExecuteReaderAsync(cmd, id, ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            var kind = PersistedVocabularies.DocLinkSourceKind.FromStored(r.GetString(1));
            var category = r.GetString(3);
            var docId = r.GetString(4);
            var column = r.GetString(9);
            rows.Add(new DocLinkRecord(
                r.GetGuid(0),
                new DocLinkSource(kind, r.GetString(2), category.Length == 0 ? null : PersistedVocabularies.DocCategory.FromStored(category), docId.Length == 0 ? null : docId),
                new DocLinkTarget(PersistedVocabularies.DocLinkTargetKind.FromStored(r.GetString(5)), r.GetString(6), r.GetString(7), r.GetString(8), column.Length == 0 ? null : column),
                r.GetString(10), r.GetFieldValue<DateTimeOffset>(11)));
        }

        return rows;
    }

    private static void BindSource(DbCommand cmd, DocLinkSource source)
    {
        cmd.AddBound("@source_kind", PersistedVocabularies.DocLinkSourceKind.ToStored(source.Kind));
        cmd.AddBound("@app_id", source.AppId);
        cmd.AddBound("@category", StoredCategory(source.Category));
        cmd.AddBound("@doc_id", source.DocId ?? string.Empty);
    }

    /// <summary>SHA-256 over the full uniqueness key; the unique index covers this hash because the raw key exceeds SQL Server's 1700-byte index limit.</summary>
    internal static byte[] ComputeKeyHash(DocLinkSource source, DocLinkTarget t)
    {
        var key = string.Join('\u001f', PersistedVocabularies.DocLinkSourceKind.ToStored(source.Kind), source.AppId, StoredCategory(source.Category), source.DocId ?? string.Empty,
            PersistedVocabularies.DocLinkTargetKind.ToStored(t.Kind), t.Domain, t.Schema, t.Name, t.Column ?? string.Empty);
        return System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(key));
    }

    /// <summary>The stored category of a link source; an application source has none and stores the empty string.</summary>
    private static string StoredCategory(DocCategory? category) => category is { } c ? PersistedVocabularies.DocCategory.ToStored(c) : string.Empty;
}
