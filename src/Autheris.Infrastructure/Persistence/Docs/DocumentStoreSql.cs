namespace Autheris.Infrastructure.Persistence.Docs;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Text.Json;
using Autheris.Application.Docs.Interfaces;
using Autheris.Domain.Model;

internal static class DocumentStoreSql
{
    public const string CreateOfficialPgSql = "INSERT INTO DOC_OFFICIAL_DOCUMENTS (app_id, category, doc_id, title, content, content_sha256, byte_count, metadata_json, version, updated_at, deleted_at) VALUES (@app_id, @category, @doc_id, @title, @content, @content_sha256, @byte_count, @metadata_json, 1, @updated_at, NULL) ON CONFLICT (app_id, category, doc_id) DO UPDATE SET title = EXCLUDED.title, content = EXCLUDED.content, content_sha256 = EXCLUDED.content_sha256, byte_count = EXCLUDED.byte_count, metadata_json = EXCLUDED.metadata_json, version = DOC_OFFICIAL_DOCUMENTS.version + 1, updated_at = EXCLUDED.updated_at, deleted_at = NULL WHERE DOC_OFFICIAL_DOCUMENTS.deleted_at IS NOT NULL RETURNING version";
    public const string CreateOfficialSsSql = "MERGE INTO DOC_OFFICIAL_DOCUMENTS WITH (HOLDLOCK) AS t USING (VALUES (@app_id, @category, @doc_id)) AS s (app_id, category, doc_id) ON t.app_id = s.app_id AND t.category = s.category AND t.doc_id = s.doc_id WHEN MATCHED AND t.deleted_at IS NOT NULL THEN UPDATE SET title = @title, content = @content, content_sha256 = @content_sha256, byte_count = @byte_count, metadata_json = @metadata_json, version = t.version + 1, updated_at = @updated_at, deleted_at = NULL WHEN NOT MATCHED THEN INSERT (app_id, category, doc_id, title, content, content_sha256, byte_count, metadata_json, version, updated_at, deleted_at) VALUES (@app_id, @category, @doc_id, @title, @content, @content_sha256, @byte_count, @metadata_json, 1, @updated_at, NULL) OUTPUT INSERTED.version;";

    public const string LockOfficialPgSql = "SELECT byte_count, version, deleted_at FROM DOC_OFFICIAL_DOCUMENTS WHERE app_id = @app_id AND category = @category AND doc_id = @doc_id FOR UPDATE";
    public const string LockOfficialSsSql = "SELECT byte_count, version, deleted_at FROM DOC_OFFICIAL_DOCUMENTS WITH (UPDLOCK, ROWLOCK) WHERE app_id = @app_id AND category = @category AND doc_id = @doc_id";

    public const string UpdateOfficialSql = "UPDATE DOC_OFFICIAL_DOCUMENTS SET title = @title, content = @content, content_sha256 = @content_sha256, byte_count = @byte_count, metadata_json = @metadata_json, version = version + 1, updated_at = @updated_at WHERE app_id = @app_id AND category = @category AND doc_id = @doc_id";
    public const string SoftDeleteOfficialSql = "UPDATE DOC_OFFICIAL_DOCUMENTS SET version = version + 1, updated_at = @updated_at, deleted_at = @updated_at WHERE app_id = @app_id AND category = @category AND doc_id = @doc_id";

    public const string PurgeTenantDocsSql = "DELETE FROM DOC_TENANT_DOCUMENTS";
    public const string PurgeTenantUsageSql = "DELETE FROM DOC_TENANT_USAGE";
    public const string PurgeOfficialTombstonesSql = "DELETE FROM DOC_OFFICIAL_DOCUMENTS WHERE deleted_at IS NOT NULL AND deleted_at < @cutoff";
    public const string PurgeTenantTombstonesSql = "DELETE FROM DOC_TENANT_DOCUMENTS WHERE deleted_at IS NOT NULL AND deleted_at < @cutoff";
    public const string GetOfficialSql = "SELECT app_id, category, doc_id, title, content, content_sha256, byte_count, metadata_json, version, updated_at, deleted_at, discovery_hidden FROM DOC_OFFICIAL_DOCUMENTS WHERE app_id = @app_id AND category = @category AND doc_id = @doc_id AND deleted_at IS NULL";
    public const string SetHiddenOfficialSql = "UPDATE DOC_OFFICIAL_DOCUMENTS SET discovery_hidden = @hidden, updated_at = @updated_at WHERE app_id = @app_id AND category = @category AND doc_id = @doc_id AND deleted_at IS NULL";
    public const string GetUsageSql = "SELECT doc_count, total_bytes, updated_at FROM DOC_TENANT_USAGE WHERE id = 1";

    public const string ReadAllChangedSql = "SELECT app_id, category, doc_id, title, content, content_sha256, byte_count, metadata_json, version, updated_at, deleted_at, discovery_hidden FROM DOC_OFFICIAL_DOCUMENTS ORDER BY updated_at ASC, doc_id ASC";
    public const string ReadChangedSinceSql = "SELECT app_id, category, doc_id, title, content, content_sha256, byte_count, metadata_json, version, updated_at, deleted_at, discovery_hidden FROM DOC_OFFICIAL_DOCUMENTS WHERE updated_at >= @since ORDER BY updated_at ASC, doc_id ASC";

    internal sealed record DocMeta(IReadOnlyList<string>? Tags, string? ErrorCode, string? AuthorSid);

    public static void BindKey(DbCommand cmd, string appId, DocCategory category, string docId)
    {
        cmd.AddBound("@app_id", appId);
        cmd.AddBound("@category", PersistedVocabularies.DocCategory.ToStored(category));
        cmd.AddBound("@doc_id", docId);
    }

    public static void BindPayload(DbCommand cmd, DocRecord doc, DateTimeOffset updatedAt)
    {
        BindKey(cmd, doc.AppId, doc.Category, doc.DocId);
        cmd.AddBound("@title", doc.Title);
        cmd.AddBound("@content", doc.Content);
        cmd.AddBound("@content_sha256", doc.ContentSha256);
        cmd.AddBound("@byte_count", doc.ByteCount, DbType.Int32);
        var meta = doc.Tags.Count == 0 && doc.ErrorCode is null && doc.AuthorSid is null
            ? null
            : JsonSerializer.Serialize(new DocMeta(doc.Tags, doc.ErrorCode, doc.AuthorSid));
        cmd.AddBound("@metadata_json", (object?)meta ?? DBNull.Value, DbType.String);
        cmd.AddBound("@updated_at", updatedAt.ToUniversalTime(), DbType.DateTimeOffset);
    }

    public static DocRecord ReadDoc(DbDataReader r, int o)
    {
        var metaJson = r.IsDBNull(o + 7) ? null : r.GetString(o + 7);
        var meta = metaJson is null ? null : JsonSerializer.Deserialize<DocMeta>(metaJson);
        return new DocRecord(
            r.GetString(o), PersistedVocabularies.DocCategory.FromStored(r.GetString(o + 1)), r.GetString(o + 2),
            r.GetString(o + 3), r.GetString(o + 4), r.GetString(o + 5), r.GetInt32(o + 6),
            meta?.Tags ?? [], meta?.ErrorCode, meta?.AuthorSid,
            r.GetInt64(o + 8), r.GetFieldValue<DateTimeOffset>(o + 9), r.IsDBNull(o + 10) ? null : r.GetFieldValue<DateTimeOffset>(o + 10),
            r.GetBoolean(o + 11));
    }
}
