namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Catalog;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Logging;

public partial class GovernanceRepository
{
    internal bool IsPostgreSql => _dialect is PostgreSqlGovernanceDialect;

    internal KeyDefinitionDialect KeyDialect => IsPostgreSql ? CatalogKeyDefinitionStore.PostgreSql : CatalogKeyDefinitionStore.SqlServer;

    private string SelectTableColumnsSql => IsPostgreSql ? CatalogSql.SelectTableColumnsSqlPg : CatalogSql.SelectTableColumnsSqlSs;
    private string SelectActiveBatchTableColumnsSql => IsPostgreSql ? CatalogSql.SelectActiveBatchTableColumnsSqlPg : CatalogSql.SelectActiveBatchTableColumnsSqlSs;
    internal string UpsertTableSql => IsPostgreSql ? CatalogSql.UpsertTableSqlPg : CatalogSql.UpsertTableSqlSs;
    internal string InsertColumnSql => IsPostgreSql ? CatalogSql.InsertColumnSqlPg : CatalogSql.InsertColumnSqlSs;
    private string RelationsForParentTableSql => IsPostgreSql ? CatalogSql.RelationsForParentTableSqlPg : CatalogSql.RelationsForParentTableSqlSs;
    private string AllRelationsSql => IsPostgreSql ? CatalogSql.AllRelationsSqlPg : CatalogSql.AllRelationsSqlSs;
    private string InsertRelationSql => IsPostgreSql ? CatalogSql.InsertRelationSqlPg : CatalogSql.InsertRelationSqlSs;
    private string CatalogVersionSql => IsPostgreSql ? CatalogSql.CatalogVersionSqlPg : CatalogSql.CatalogVersionSqlSs;
    private string BumpCatalogVersionSql => IsPostgreSql ? CatalogSql.BumpCatalogVersionSqlPg : CatalogSql.BumpCatalogVersionSqlSs;

    internal static class CatalogSql
    {
        public const string SelectTableEntitySql = @"SELECT id, source_type, source_name, schema_name, table_name, display_name, is_active, data_source_type, http_endpoint_json, plugin_name, description, long_description, doc_source, required_filter_columns_json, texts_json, min_group_size, non_personal, dbt_unique_id, object_kind, metric_view_count_measure, source_description, source_meta_json
FROM TABLES
WHERE LOWER(source_name) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table)";

        public const string SelectActiveTableSummariesSql = "SELECT id, source_name, schema_name, table_name FROM TABLES WHERE is_active = 1";

        public const string SelectActiveSqlSourceTypesSql = "SELECT source_type, source_name, schema_name, table_name FROM TABLES WHERE is_active = 1 AND data_source_type = 0";

        public const string SelectActiveTableEntitiesSql = @"SELECT id, source_type, source_name, schema_name, table_name,
       display_name, is_active,
       data_source_type, http_endpoint_json, plugin_name,
       description, long_description, doc_source,
       required_filter_columns_json, texts_json,
       min_group_size, non_personal, dbt_unique_id, object_kind, metric_view_count_measure, source_description, source_meta_json
FROM TABLES
WHERE is_active = 1";

        public const string SelectTablesWherePrefix = @"SELECT id, source_type, source_name, schema_name, table_name,
       display_name, is_active,
       data_source_type, http_endpoint_json, plugin_name,
       description, long_description, doc_source,
       required_filter_columns_json, texts_json,
       min_group_size, non_personal, dbt_unique_id, object_kind, metric_view_count_measure, source_description, source_meta_json
FROM TABLES
WHERE ";

        public const string SelectTablesWithUpdLockWherePrefix = @"SELECT id, source_type, source_name, schema_name, table_name,
       display_name, is_active,
       data_source_type, http_endpoint_json, plugin_name,
       description, long_description, doc_source,
       required_filter_columns_json, texts_json,
       min_group_size, non_personal, dbt_unique_id, object_kind, metric_view_count_measure, source_description, source_meta_json
FROM TABLES WITH (UPDLOCK, ROWLOCK)
WHERE ";

        public const string SelectColumnsByTableIdsPrefixPg = @"SELECT c.id, c.table_id, c.column_name, c.data_type,
       m.mask_function, m.params_json, m.key_ref,
       c.description, c.long_description, c.meta_json, c.doc_source,
       c.display_name, c.texts_json, c.""collation"", c.length_semantics, c.column_role
FROM TABLE_COLUMNS c
LEFT JOIN COLUMN_MASK_OVERRIDES m ON c.id = m.table_column_id AND m.scope = '*' AND m.code IS NULL
WHERE c.table_id IN (";

        public const string SelectColumnsByTableIdsPrefixSs = @"SELECT c.id, c.table_id, c.column_name, c.data_type,
       m.mask_function, m.params_json, m.key_ref,
       c.description, c.long_description, c.meta_json, c.doc_source,
       c.display_name, c.texts_json, c.[collation], c.length_semantics, c.column_role
FROM TABLE_COLUMNS c
LEFT JOIN COLUMN_MASK_OVERRIDES m ON c.id = m.table_column_id AND m.scope = '*' AND m.code IS NULL
WHERE c.table_id IN (";

        public const string SelectTableColumnsSqlPg = @"SELECT c.id, c.table_id, c.column_name, c.data_type,
       m.mask_function, m.params_json, m.key_ref,
       c.description, c.long_description, c.meta_json, c.doc_source,
       c.display_name, c.texts_json, c.""collation"", c.length_semantics, c.column_role
FROM TABLE_COLUMNS c
LEFT JOIN COLUMN_MASK_OVERRIDES m ON c.id = m.table_column_id AND m.scope = '*' AND m.code IS NULL
WHERE c.table_id = @tableId
ORDER BY c.ordinal, c.column_name";

        public const string SelectTableColumnsSqlSs = @"SELECT c.id, c.table_id, c.column_name, c.data_type,
       m.mask_function, m.params_json, m.key_ref,
       c.description, c.long_description, c.meta_json, c.doc_source,
       c.display_name, c.texts_json, c.[collation], c.length_semantics, c.column_role
FROM TABLE_COLUMNS c
LEFT JOIN COLUMN_MASK_OVERRIDES m ON c.id = m.table_column_id AND m.scope = '*' AND m.code IS NULL
WHERE c.table_id = @tableId
ORDER BY c.ordinal, c.column_name";

        public const string SelectActiveBatchTableColumnsSqlPg = @"SELECT c.id, c.table_id, c.column_name, c.data_type,
       m.mask_function, m.params_json, m.key_ref,
       c.description, c.long_description, c.meta_json, c.doc_source,
       c.display_name, c.texts_json, c.""collation"", c.length_semantics, c.column_role
FROM TABLE_COLUMNS c
LEFT JOIN COLUMN_MASK_OVERRIDES m ON c.id = m.table_column_id AND m.scope = '*' AND m.code IS NULL
INNER JOIN TABLES t ON c.table_id = t.id
WHERE t.is_active = 1
ORDER BY c.table_id, c.ordinal, c.column_name";

        public const string SelectActiveBatchTableColumnsSqlSs = @"SELECT c.id, c.table_id, c.column_name, c.data_type,
       m.mask_function, m.params_json, m.key_ref,
       c.description, c.long_description, c.meta_json, c.doc_source,
       c.display_name, c.texts_json, c.[collation], c.length_semantics, c.column_role
FROM TABLE_COLUMNS c
LEFT JOIN COLUMN_MASK_OVERRIDES m ON c.id = m.table_column_id AND m.scope = '*' AND m.code IS NULL
INNER JOIN TABLES t ON c.table_id = t.id
WHERE t.is_active = 1
ORDER BY c.table_id, c.ordinal, c.column_name";

        public const string UpsertTableSqlPg = @"INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active, data_source_type, http_endpoint_json, plugin_name, description, long_description, doc_source, required_filter_columns_json, texts_json, min_group_size, non_personal, dbt_unique_id, object_kind, metric_view_count_measure, source_description, source_meta_json)
VALUES (@id, @sourceType, @domain, @schema, @tableName, @displayName, @active, @dst, @httpJson, @plugin, @desc, @longDesc, @docSource, @requiredFilterColumnsJson, @textsJson, @minGroupSize, @nonPersonal, @dbtUniqueId, @objectKind, @metricViewCountMeasure, @sourceDescription, @sourceMetaJson)
ON CONFLICT (id) DO UPDATE SET
    source_type = EXCLUDED.source_type,
    source_name = EXCLUDED.source_name,
    schema_name = EXCLUDED.schema_name,
    table_name = EXCLUDED.table_name,
    display_name = EXCLUDED.display_name,
    is_active = EXCLUDED.is_active,
    data_source_type = EXCLUDED.data_source_type,
    http_endpoint_json = EXCLUDED.http_endpoint_json,
    plugin_name = EXCLUDED.plugin_name,
    description = COALESCE(EXCLUDED.description, TABLES.description),
    long_description = COALESCE(EXCLUDED.long_description, TABLES.long_description),
    doc_source = COALESCE(EXCLUDED.doc_source, TABLES.doc_source),
    required_filter_columns_json = EXCLUDED.required_filter_columns_json,
    texts_json = EXCLUDED.texts_json,
    min_group_size = EXCLUDED.min_group_size,
    non_personal = EXCLUDED.non_personal,
    dbt_unique_id = COALESCE(EXCLUDED.dbt_unique_id, TABLES.dbt_unique_id), object_kind = EXCLUDED.object_kind, metric_view_count_measure = EXCLUDED.metric_view_count_measure, source_description = EXCLUDED.source_description, source_meta_json = EXCLUDED.source_meta_json";

        public const string UpsertTableSqlSs = @"MERGE dbo.TABLES WITH (HOLDLOCK) AS t
USING (SELECT @id AS id) AS s
ON t.id = s.id
WHEN MATCHED THEN UPDATE SET
    source_type = @sourceType,
    source_name = @domain,
    schema_name = @schema,
    table_name = @tableName,
    display_name = @displayName,
    is_active = @active,
    data_source_type = @dst,
    http_endpoint_json = @httpJson,
    plugin_name = @plugin,
    description = COALESCE(@desc, t.description),
    long_description = COALESCE(@longDesc, t.long_description),
    doc_source = COALESCE(@docSource, t.doc_source),
    required_filter_columns_json = @requiredFilterColumnsJson,
    texts_json = @textsJson,
    min_group_size = @minGroupSize,
    non_personal = @nonPersonal,
    dbt_unique_id = COALESCE(@dbtUniqueId, t.dbt_unique_id), object_kind = @objectKind, metric_view_count_measure = @metricViewCountMeasure, source_description = @sourceDescription, source_meta_json = @sourceMetaJson
WHEN NOT MATCHED THEN INSERT (id, source_type, source_name, schema_name, table_name, display_name, is_active, data_source_type, http_endpoint_json, plugin_name, description, long_description, doc_source, required_filter_columns_json, texts_json, min_group_size, non_personal, dbt_unique_id, object_kind, metric_view_count_measure, source_description, source_meta_json)
    VALUES (@id, @sourceType, @domain, @schema, @tableName, @displayName, @active, @dst, @httpJson, @plugin, @desc, @longDesc, @docSource, @requiredFilterColumnsJson, @textsJson, @minGroupSize, @nonPersonal, @dbtUniqueId, @objectKind, @metricViewCountMeasure, @sourceDescription, @sourceMetaJson);";

        public const string InsertColumnSqlPg = @"INSERT INTO TABLE_COLUMNS (id, table_id, column_name, data_type, description, long_description, doc_source, meta_json, display_name, texts_json, ""collation"", length_semantics, column_role, ordinal)
VALUES (@id, @tableId, @columnName, @dataType, @description, @longDescription, @docSource, @metaJson, @displayName, @textsJson, @collation, @lengthSemantics, @columnRole,
    (SELECT COALESCE(MAX(ordinal), 0) + 1 FROM TABLE_COLUMNS WHERE table_id = @tableId))
ON CONFLICT (id) DO UPDATE SET
    data_type = EXCLUDED.data_type,
    description = COALESCE(EXCLUDED.description, TABLE_COLUMNS.description),
    long_description = COALESCE(EXCLUDED.long_description, TABLE_COLUMNS.long_description),
    doc_source = COALESCE(EXCLUDED.doc_source, TABLE_COLUMNS.doc_source),
    meta_json = COALESCE(EXCLUDED.meta_json, TABLE_COLUMNS.meta_json),
    display_name = EXCLUDED.display_name,
    texts_json = EXCLUDED.texts_json,
    ""collation"" = EXCLUDED.""collation"", length_semantics = EXCLUDED.length_semantics, column_role = EXCLUDED.column_role";

        public const string InsertColumnSqlSs = @"MERGE dbo.TABLE_COLUMNS WITH (HOLDLOCK) AS t
USING (SELECT @id AS id, (SELECT COALESCE(MAX(ordinal), 0) + 1 FROM dbo.TABLE_COLUMNS WHERE table_id = @tableId) AS ordinal) AS s
ON t.id = s.id
WHEN MATCHED THEN UPDATE SET
    data_type = @dataType,
    description = COALESCE(@description, t.description),
    long_description = COALESCE(@longDescription, t.long_description),
    doc_source = COALESCE(@docSource, t.doc_source),
    meta_json = COALESCE(@metaJson, t.meta_json),
    display_name = @displayName,
    texts_json = @textsJson,
    [collation] = @collation, length_semantics = @lengthSemantics, column_role = @columnRole
WHEN NOT MATCHED THEN INSERT (id, table_id, column_name, data_type, description, long_description, doc_source, meta_json, display_name, texts_json, [collation], length_semantics, column_role, ordinal)
    VALUES (@id, @tableId, @columnName, @dataType, @description, @longDescription, @docSource, @metaJson, @displayName, @textsJson, @collation, @lengthSemantics, @columnRole, s.ordinal);";

        public const string ActiveTableIdentifierSql = "SELECT source_name, schema_name, table_name FROM TABLES WHERE LOWER(source_name) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table) AND is_active = 1";

        public const string TableEpochSql = @"SELECT epoch FROM POLICY_EPOCHS
WHERE LOWER(domain) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table)";

        public const string SelectChangedTablesSinceSql = @"SELECT domain, schema_name, table_name
FROM POLICY_EPOCHS
WHERE change_version > @sinceVersion
ORDER BY change_version, table_id";

        public const string UpdateTableEpochChangeVersionSql = @"UPDATE POLICY_EPOCHS
SET change_version = @changeVersion, updated_at = @now
WHERE LOWER(domain) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table)";

        public const string SelectRelationTableIdentifiersSql = @"SELECT tp.source_name, tp.schema_name, tp.table_name,
       tc.source_name, tc.schema_name, tc.table_name
FROM TABLE_RELATIONS r
JOIN TABLES tp ON r.parent_table_id = tp.id
JOIN TABLES tc ON r.child_table_id = tc.id
WHERE r.id = @id";

        // Issue #1099: relations are read in a content-based order (parent, child, name) instead of by their random id, so the
        // same catalog yields the same order after a re-import; r.id then k.key_ordinal keep the rows of one relation together.
        public const string RelationsForParentTableSqlPg = @"SELECT r.id, r.parent_table_id, r.child_table_id, r.relation_name, r.cardinality,
       tp.source_name, tp.schema_name, tp.table_name,
       tc.source_name, tc.schema_name, tc.table_name,
       k.key_ordinal, k.parent_column, k.child_column,
       COALESCE(r.allow_cross_data_source, FALSE),
       COALESCE(r.source, 'manual')
FROM TABLE_RELATIONS r
JOIN TABLES tp ON r.parent_table_id = tp.id
JOIN TABLES tc ON r.child_table_id = tc.id
LEFT JOIN TABLE_RELATION_KEYS k ON k.relation_id = r.id
WHERE LOWER(tp.source_name) = LOWER(@pDomain) AND LOWER(tp.schema_name) = LOWER(@pSchema) AND LOWER(tp.table_name) = LOWER(@pTable)
ORDER BY tp.source_name, tp.schema_name, tp.table_name, tc.source_name, tc.schema_name, tc.table_name, r.relation_name, r.id, k.key_ordinal";

        public const string RelationsForParentTableSqlSs = @"SELECT r.id, r.parent_table_id, r.child_table_id, r.relation_name, r.cardinality,
       tp.source_name, tp.schema_name, tp.table_name,
       tc.source_name, tc.schema_name, tc.table_name,
       k.key_ordinal, k.parent_column, k.child_column,
       COALESCE(r.allow_cross_data_source, 0),
       COALESCE(r.source, N'manual')
FROM TABLE_RELATIONS r
JOIN TABLES tp ON r.parent_table_id = tp.id
JOIN TABLES tc ON r.child_table_id = tc.id
LEFT JOIN TABLE_RELATION_KEYS k ON k.relation_id = r.id
WHERE LOWER(tp.source_name) = LOWER(@pDomain) AND LOWER(tp.schema_name) = LOWER(@pSchema) AND LOWER(tp.table_name) = LOWER(@pTable)
ORDER BY tp.source_name, tp.schema_name, tp.table_name, tc.source_name, tc.schema_name, tc.table_name, r.relation_name, r.id, k.key_ordinal";

        public const string AllRelationsSqlPg = @"SELECT r.id, r.parent_table_id, r.child_table_id, r.relation_name, r.cardinality,
       COALESCE(tp.source_name, 'default'), tp.schema_name, tp.table_name,
       COALESCE(tc.source_name, 'default'), tc.schema_name, tc.table_name,
       k.key_ordinal, k.parent_column, k.child_column,
       COALESCE(r.allow_cross_data_source, FALSE),
       COALESCE(r.source, 'manual')
FROM TABLE_RELATIONS r
JOIN TABLES tp ON r.parent_table_id = tp.id
JOIN TABLES tc ON r.child_table_id = tc.id
LEFT JOIN TABLE_RELATION_KEYS k ON k.relation_id = r.id
ORDER BY tp.source_name, tp.schema_name, tp.table_name, tc.source_name, tc.schema_name, tc.table_name, r.relation_name, r.id, k.key_ordinal";

        public const string AllRelationsSqlSs = @"SELECT r.id, r.parent_table_id, r.child_table_id, r.relation_name, r.cardinality,
       COALESCE(tp.source_name, 'default'), tp.schema_name, tp.table_name,
       COALESCE(tc.source_name, 'default'), tc.schema_name, tc.table_name,
       k.key_ordinal, k.parent_column, k.child_column,
       COALESCE(r.allow_cross_data_source, 0),
       COALESCE(r.source, N'manual')
FROM TABLE_RELATIONS r
JOIN TABLES tp ON r.parent_table_id = tp.id
JOIN TABLES tc ON r.child_table_id = tc.id
LEFT JOIN TABLE_RELATION_KEYS k ON k.relation_id = r.id
ORDER BY tp.source_name, tp.schema_name, tp.table_name, tc.source_name, tc.schema_name, tc.table_name, r.relation_name, r.id, k.key_ordinal";

        public const string SelectExistingRelationSql = "SELECT cardinality FROM TABLE_RELATIONS WHERE parent_table_id = @pId AND child_table_id = @cId AND relation_name = @relName";

        public const string InsertRelationSqlPg = @"INSERT INTO TABLE_RELATIONS (id, parent_table_id, child_table_id, relation_name, cardinality, allow_cross_data_source, source)
VALUES (@id, @pId, @cId, @relName, @card, @allowCross, @relSource)
ON CONFLICT (parent_table_id, child_table_id, relation_name) DO UPDATE SET cardinality = EXCLUDED.cardinality
RETURNING id, (xmax = 0) AS inserted";

        public const string InsertRelationSqlSs = @"MERGE TABLE_RELATIONS WITH (HOLDLOCK) AS target
USING (SELECT @pId AS parent_table_id, @cId AS child_table_id, @relName AS relation_name) AS source
ON target.parent_table_id = source.parent_table_id AND target.child_table_id = source.child_table_id AND target.relation_name = source.relation_name
WHEN MATCHED THEN UPDATE SET cardinality = @card
WHEN NOT MATCHED THEN INSERT (id, parent_table_id, child_table_id, relation_name, cardinality, allow_cross_data_source, source)
    VALUES (@id, @pId, @cId, @relName, @card, @allowCross, @relSource)
OUTPUT inserted.id, $action;";

        public const string DeleteRelationByIdSql = "DELETE FROM TABLE_RELATIONS WHERE id = @id";

        public const string DeleteRelationByIdAndSourceSql = "DELETE FROM TABLE_RELATIONS WHERE id = @id AND COALESCE(source, 'manual') = @relSource";

        public const string DeleteRelationKeysByRelationIdSql = "DELETE FROM TABLE_RELATION_KEYS WHERE relation_id = @id";

        public const string ResolveActiveTableIdSql = "SELECT id FROM TABLES WHERE LOWER(source_name) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table) AND is_active = 1";

        public const string CatalogVersionSqlPg = "SELECT structure_version, content_version FROM catalog_state WHERE id = 1;";

        public const string CatalogVersionSqlSs = "SELECT structure_version, content_version FROM CATALOG_STATE WHERE id = 1;";

        public const string BumpCatalogVersionSqlPg = @"UPDATE catalog_state
SET structure_version = structure_version + @structureDelta,
    content_version = content_version + @contentDelta,
    updated_at = @now::timestamptz
WHERE id = 1
RETURNING structure_version, content_version;";

        public const string BumpCatalogVersionSqlSs = @"UPDATE CATALOG_STATE
SET structure_version = structure_version + @structureDelta,
    content_version = content_version + @contentDelta,
    updated_at = @now
OUTPUT inserted.structure_version, inserted.content_version
WHERE id = 1;";
    }
}
