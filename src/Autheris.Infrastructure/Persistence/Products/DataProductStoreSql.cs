namespace Autheris.Infrastructure.Persistence.Products;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using Autheris.Application.Catalog;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence.Catalog;

/// <summary>Constant SQL of the data product store.</summary>
internal static class DataProductStoreSql
{
    /// <summary>The one column list of every SELECT that feeds <see cref="ReadProduct"/>.</summary>
    internal const string Columns = "id, product_schema, product_name, kind, definition, definition_hash, base_objects_json, columns_json, created_by, authority, status, managed_by, load_json, limits_json, description, owner_group_sid, default_class, visibility, version, created_at, updated_at, source_meta_json, lifecycle, sunset_at, replacement_schema, replacement_name";

    public const string GetSql = "SELECT " + Columns + " FROM DATA_PRODUCTS WHERE product_schema = @product_schema AND product_name = @product_name";
    public const string GetByIdSql = "SELECT " + Columns + " FROM DATA_PRODUCTS WHERE id = @id";
    public const string ListPgSql = "SELECT " + Columns + " FROM DATA_PRODUCTS WHERE (product_schema > @after_schema OR (product_schema = @after_schema AND product_name > @after_name)) ORDER BY product_schema, product_name LIMIT @limit";
    public const string ListSsSql = "SELECT TOP (@limit) " + Columns + " FROM DATA_PRODUCTS WHERE (product_schema > @after_schema OR (product_schema = @after_schema AND product_name > @after_name)) ORDER BY product_schema, product_name";
    // The schedule worker enumerates every scheduled view and every invalid view of the other load modes (keyset on schema, name).
    private const string ScheduledWhere = " FROM DATA_PRODUCTS WHERE kind = 'VIEW' AND status IN ('ACTIVE', 'STALE', 'INVALID') AND (status = 'INVALID' OR load_json LIKE '%\"Mode\":\"Schedule\"%') AND (product_schema > @after_schema OR (product_schema = @after_schema AND product_name > @after_name)) ORDER BY product_schema, product_name";
    public const string ListScheduledPgSql = "SELECT " + Columns + ScheduledWhere + " LIMIT @limit";
    public const string ListScheduledSsSql = "SELECT TOP (@limit) " + Columns + ScheduledWhere;
    // Products whose owner grants disagree with the stored owner (no owner once retired), see OwnerGrantMismatchSql.
    private static readonly string OwnerGrantMismatchWhere =
        " FROM DATA_PRODUCTS WHERE id > @after_id AND EXISTS (SELECT 1 FROM TABLES t WHERE t.id = DATA_PRODUCTS.id) AND " +
        OwnerGrantMismatchSql.Condition("DATA_PRODUCTS.id", "(CASE WHEN DATA_PRODUCTS.status = 'RETIRED' THEN NULL ELSE DATA_PRODUCTS.owner_group_sid END)") + " ORDER BY id";
    public static readonly string ListOwnerGrantMismatchesPgSql = "SELECT " + Columns + OwnerGrantMismatchWhere + " LIMIT @limit";
    public static readonly string ListOwnerGrantMismatchesSsSql = "SELECT TOP (@limit) " + Columns + OwnerGrantMismatchWhere;
    public const string ExistsSql = "SELECT 1 FROM DATA_PRODUCTS WHERE product_schema = @product_schema AND product_name = @product_name";
    public const string InsertSql = "INSERT INTO DATA_PRODUCTS (" + Columns + ") VALUES (@id, @product_schema, @product_name, @kind, @definition, @definition_hash, @base_objects_json, @columns_json, @created_by, @authority, @status, @managed_by, @load_json, @limits_json, @description, @owner_group_sid, @default_class, @visibility, @version, @created_at, @updated_at, @source_meta_json, @lifecycle, @sunset_at, @replacement_schema, @replacement_name)";
    public const string UpdateSql = "UPDATE DATA_PRODUCTS SET definition = @definition, definition_hash = @definition_hash, base_objects_json = @base_objects_json, columns_json = @columns_json, status = @status, managed_by = @managed_by, load_json = @load_json, limits_json = @limits_json, description = @description, owner_group_sid = @owner_group_sid, default_class = @default_class, visibility = @visibility, version = @version, updated_at = @updated_at, source_meta_json = @source_meta_json WHERE id = @id AND product_schema = @product_schema AND product_name = @product_name AND version = @expected_version";

    public const string InsertVersionSql = "INSERT INTO DATA_PRODUCT_VERSIONS (product_id, version, definition_hash, definition, author, authority, created_at) VALUES (@product_id, @version, @definition_hash, @definition, @author, @authority, @created_at)";
    public const string SelectVersionsSql = "SELECT product_id, version, definition_hash, definition, author, authority, created_at FROM DATA_PRODUCT_VERSIONS WHERE product_id = @product_id ORDER BY version";
    public const string DeleteCreatedSql = "DELETE FROM DATA_PRODUCTS WHERE id = @id AND version = @expected_version AND status <> 'RETIRED'";
    public const string DeleteAllVersionsSql = "DELETE FROM DATA_PRODUCT_VERSIONS WHERE product_id = @product_id";
    public const string DeleteSingleVersionSql = "DELETE FROM DATA_PRODUCT_VERSIONS WHERE product_id = @product_id AND version = @version";

    private static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };

    private sealed record LineageDto(string Table, string Column);

    private sealed record ColumnDto(string Name, string DataType, ProductColumnClass Class, List<LineageDto> Lineage, string? DeclassifiedBy, string? DeclassificationReason, string? SourceProtection = null);

    public static string Normalize(string value) => value.Trim().ToLowerInvariant();

    public static void BindKey(DbCommand cmd, string schema, string name)
    {
        cmd.AddBound("@product_schema", schema);
        cmd.AddBound("@product_name", name);
    }

    public static void BindProduct(DbCommand cmd, DataProduct p)
    {
        BindKey(cmd, p.Schema, p.Name);
        cmd.AddBound("@id", p.Id.ToString("D"));
        cmd.AddBound("@kind", PersistedVocabularies.DataProductKind.ToStored(p.Kind));
        cmd.AddBound("@definition", p.Definition);
        cmd.AddBound("@definition_hash", p.DefinitionHash);
        cmd.AddBound("@base_objects_json", JsonSerializer.Serialize(p.BaseObjects.Select(static o => o.ToString()), Json));
        cmd.AddBound("@columns_json", JsonSerializer.Serialize(p.Columns.Select(ToDto), Json));
        cmd.AddBound("@created_by", p.CreatedBy.Value);
        cmd.AddBound("@authority", PersistedVocabularies.ProductAuthority.ToStored(p.Authority));
        cmd.AddBound("@status", PersistedVocabularies.DataProductStatus.ToStored(p.Status));
        cmd.AddBound("@managed_by", (object?)p.ManagedBy ?? DBNull.Value, DbType.String);
        cmd.AddBound("@load_json", JsonSerializer.Serialize(p.Load, Json));
        cmd.AddBound("@limits_json", JsonSerializer.Serialize(p.Limits, Json));
        cmd.AddBound("@description", (object?)p.Description ?? DBNull.Value, DbType.String);
        cmd.AddBound("@owner_group_sid", (object?)p.OwnerGroupSid?.Value ?? DBNull.Value, DbType.String);
        cmd.AddBound("@default_class", (object?)p.DefaultClass?.ToCanonicalName() ?? DBNull.Value, DbType.String);
        cmd.AddBound("@visibility", p.Visibility.NormalizeOrOnRequest().ToCanonicalName(), DbType.String);
        cmd.AddBound("@version", p.Version, DbType.Int32);
        cmd.AddBound("@created_at", p.CreatedAt.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@updated_at", p.UpdatedAt.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@source_meta_json", (object?)CatalogTablePersistedProjection.SerializeSourceMeta(p.SourceMeta) ?? DBNull.Value, DbType.String);

        // The lifecycle columns are written when a product is created. A replace never writes them (UpdateSql omits them), so a load or a sync
        // cannot change the lifecycle; the lifecycle store does.
        cmd.AddBound("@lifecycle", PersistedVocabularies.DataProductLifecycle.ToStored(p.Lifecycle));
        cmd.AddBound("@sunset_at", p.SunsetAt is { } sunset ? (object)sunset.ToUniversalTime() : DBNull.Value, DbType.DateTimeOffset);
        cmd.AddBound("@replacement_schema", (object?)p.ReplacementSchema ?? DBNull.Value, DbType.String);
        cmd.AddBound("@replacement_name", (object?)p.ReplacementName ?? DBNull.Value, DbType.String);
    }

    public static void BindVersion(DbCommand cmd, DataProductVersion v)
    {
        cmd.AddBound("@product_id", v.ProductId.ToString("D"));
        cmd.AddBound("@version", v.Version, DbType.Int32);
        cmd.AddBound("@definition_hash", v.DefinitionHash);
        cmd.AddBound("@definition", v.Definition);
        cmd.AddBound("@author", v.Author.Value);
        cmd.AddBound("@authority", PersistedVocabularies.ProductAuthority.ToStored(v.Authority));
        cmd.AddBound("@created_at", v.CreatedAt.ToUniversalTime(), DbType.DateTimeOffset);
    }

    public static DataProduct ReadProduct(DbDataReader r) => new(
        Guid.Parse(r.GetString(0)),
        r.GetString(1),
        r.GetString(2),
        PersistedVocabularies.DataProductKind.FromStored(r.GetString(3)),
        r.GetString(4),
        r.GetString(5),
        JsonSerializer.Deserialize<List<string>>(r.GetString(6), Json)!.Select(ParseTable).ToList(),
        JsonSerializer.Deserialize<List<ColumnDto>>(r.GetString(7), Json)!.Select(FromDto).ToList(),
        new Sid(r.GetString(8)),
        PersistedVocabularies.ProductAuthority.FromStored(r.GetString(9)),
        PersistedVocabularies.DataProductStatus.FromStored(r.GetString(10)),
        r.IsDBNull(11) ? null : r.GetString(11),
        JsonSerializer.Deserialize<LoadSettings>(r.GetString(12), Json)!,
        JsonSerializer.Deserialize<ProductLimits>(r.GetString(13), Json)!,
        r.IsDBNull(14) ? null : r.GetString(14),
        r.IsDBNull(15) || string.IsNullOrWhiteSpace(r.GetString(15)) ? (Sid?)null : new Sid(r.GetString(15)),
        r.IsDBNull(16) ? (ProtectionClass?)null : ProtectionClassExtensions.ParseStoredOrConfidential(r.GetString(16)),
        CatalogVisibilityModeExtensions.ParseStoredOrOnRequest(r.IsDBNull(17) ? null : r.GetString(17)),
        r.GetInt32(18),
        r.GetFieldValue<DateTimeOffset>(19),
        r.GetFieldValue<DateTimeOffset>(20),
        ReadSourceMeta(r, 21),
        ReadLifecycle(r),
        r.FieldCount <= 23 || r.IsDBNull(23) ? null : r.GetFieldValue<DateTimeOffset>(23).ToUniversalTime(),
        r.FieldCount <= 24 || r.IsDBNull(24) ? null : r.GetString(24),
        r.FieldCount <= 25 || r.IsDBNull(25) ? null : r.GetString(25));

    /// <summary>A reader without the lifecycle column (a replica of the previous release reading during a rolling upgrade) reads the product as published.</summary>
    private static DataProductLifecycle ReadLifecycle(DbDataReader r) =>
        r.FieldCount <= 22 || r.IsDBNull(22) ? DataProductLifecycle.Published : PersistedVocabularies.DataProductLifecycle.FromStored(r.GetString(22));

    private static IReadOnlyDictionary<string, string>? ReadSourceMeta(DbDataReader r, int ordinal)
    {
        if (r.FieldCount <= ordinal || r.IsDBNull(ordinal))
        {
            return null;
        }

        var parsed = CatalogRowHydrator.ParseColumnMetaJson(r.GetString(ordinal));
        return parsed.Count > 0 ? parsed : null;
    }

    public static DataProductVersion ReadVersion(DbDataReader r) => new(
        Guid.Parse(r.GetString(0)), r.GetInt32(1), r.GetString(2), r.GetString(3), new Sid(r.GetString(4)),
        PersistedVocabularies.ProductAuthority.FromStored(r.GetString(5)), r.GetFieldValue<DateTimeOffset>(6));

    private static TableIdentifier ParseTable(string text)
    {
        var parts = text.Split('.');
        return parts.Length == 3 && TableIdentifier.TryCreate(parts[0], parts[1], parts[2], out var id)
            ? id
            : throw new InvalidOperationException("A stored product base object is not a catalog id.");
    }

    private static ColumnDto ToDto(DataProductColumn c) =>
        new(c.Name, c.DataType, c.Class, c.Lineage.Select(static l => new LineageDto(l.Table.ToString(), l.Column)).ToList(), c.DeclassifiedBy, c.DeclassificationReason, c.SourceProtection);

    private static DataProductColumn FromDto(ColumnDto c) =>
        new(c.Name, c.DataType, c.Class, c.Lineage.Select(static l => new ColumnLineage(ParseTable(l.Table), l.Column)).ToList(), c.DeclassifiedBy, c.DeclassificationReason) { SourceProtection = c.SourceProtection };
}
