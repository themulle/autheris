namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// SQL of the rank-aware column classification write. The rank expression exists once (<see cref="RankOf"/>); every dialect and every write
/// statement composes it, so an unknown or NULL stored source ranks as manual (3) everywhere. Each write statement carries the blocker
/// predicate (a higher-ranked row exists for the column in either table) and the rank guard on the conflicting or matched row, so the
/// precedence decision is made by the statement itself and never from a prior read.
/// </summary>
internal static class ColumnClassificationSql
{
    /// <summary>Rank of the source column of <paramref name="alias"/>: INGESTION 1, PROPOSAL 2, anything else 3.</summary>
    internal static string RankOf(string alias) =>
        "CASE " + alias + ".source WHEN 'INGESTION' THEN 1 WHEN 'PROPOSAL' THEN 2 ELSE 3 END";

    /// <summary>True when a row of higher rank than @rank exists for the column (any tenant when @global = 1).</summary>
    internal static readonly string Blocker =
        "EXISTS (SELECT 1 FROM COLUMN_CLASSIFICATIONS bc WHERE bc.table_column_id = @colId AND (@global = 1 OR bc.scope IN ('*', @blockTenant)) AND " + RankOf("bc") + " > @rank) "
        + "OR EXISTS (SELECT 1 FROM OBJECT_PROTECTION bp WHERE bp.table_id = @tableId AND LOWER(bp.column_name) = LOWER(@col) AND (@global = 1 OR bp.tenant_id = @blockTenant) AND " + RankOf("bp") + " > @rank)";

    internal const string SetLockTimeoutPgSql = "SET LOCAL lock_timeout = '10s'";
    internal const string SetLockTimeoutSsSql = "SET LOCK_TIMEOUT 10000";

    /// <summary>SET LOCK_TIMEOUT is session scoped on SQL Server: the previous value is read first and restored after the locked section.</summary>
    internal const string ReadLockTimeoutSsSql = "SELECT @@LOCK_TIMEOUT";

    internal static string RestoreLockTimeoutSsSql(long previousMilliseconds) =>
        "SET LOCK_TIMEOUT " + previousMilliseconds.ToString(System.Globalization.CultureInfo.InvariantCulture);

    internal const string LockColumnPgSql = "SELECT table_id, column_name FROM TABLE_COLUMNS WHERE id = @colId FOR UPDATE";
    internal const string LockColumnSsSql = "SELECT table_id, column_name FROM TABLE_COLUMNS WITH (UPDLOCK, HOLDLOCK, ROWLOCK) WHERE id = @colId";

    internal const string ReadCodesSql = "SELECT scope, code, source FROM COLUMN_CLASSIFICATIONS WHERE table_column_id = @colId AND scope = @scope ORDER BY code";
    internal const string ReadProtectionSql = "SELECT protection_class, mask_category, source FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name = @col";

    internal static readonly string BlockedProbeSql = "SELECT CASE WHEN (" + Blocker + ") THEN 1 ELSE 0 END";

    internal static readonly string UpsertCodePgSql =
        "INSERT INTO COLUMN_CLASSIFICATIONS (scope, table_column_id, code, source, assigned_by, assigned_at) "
        + "SELECT @scope, @colId, @code, @source, @by, @at WHERE NOT (" + Blocker + ") "
        + "ON CONFLICT (scope, table_column_id, code) DO UPDATE SET source = EXCLUDED.source, assigned_by = EXCLUDED.assigned_by, assigned_at = EXCLUDED.assigned_at "
        + "WHERE " + RankOf("COLUMN_CLASSIFICATIONS") + " <= @rank AND " + OwnSourceKeep("COLUMN_CLASSIFICATIONS");

    internal static readonly string UpsertCodeSsSql =
        "MERGE COLUMN_CLASSIFICATIONS WITH (HOLDLOCK) AS t "
        + "USING (SELECT @scope AS scope, @colId AS table_column_id, @code AS code WHERE NOT (" + Blocker + ")) AS s "
        + "ON t.scope = s.scope AND t.table_column_id = s.table_column_id AND t.code = s.code "
        + "WHEN MATCHED AND " + RankOf("t") + " <= @rank AND " + OwnSourceKeep("t") + " THEN UPDATE SET source = @source, assigned_by = @by, assigned_at = @at "
        + "WHEN NOT MATCHED THEN INSERT (scope, table_column_id, code, source, assigned_by, assigned_at) VALUES (@scope, @colId, @code, @source, @by, @at);";

    /// <summary>
    /// An automated writer (@ownOnly = 1) replaces only a lower-ranked row or a row it wrote itself, so an equal-rank manual row of another
    /// source (an ADMIN row against the product sync) keeps its row and its source.
    /// </summary>
    internal static string OwnSourceKeep(string alias) =>
        "(@ownOnly = 0 OR " + RankOf(alias) + " < @rank OR " + alias + ".source = @source)";

    private static readonly string DeleteCodeGuard =
        " AND " + RankOf("COLUMN_CLASSIFICATIONS") + " <= @rank AND NOT (" + Blocker + ") AND (@ownOnly = 0 OR source = @source)";

    internal static readonly string DeleteCodeSql =
        "DELETE FROM COLUMN_CLASSIFICATIONS WHERE scope = @scope AND table_column_id = @colId AND code = @code" + DeleteCodeGuard;

    internal static readonly string DeleteCodesNotInPrefix =
        "DELETE FROM COLUMN_CLASSIFICATIONS WHERE scope = @scope AND table_column_id = @colId";

    /// <summary>Appends the guard to <see cref="DeleteCodesNotInPrefix"/> (after the optional NOT IN list).</summary>
    internal static readonly string DeleteCodesGuardSuffix = DeleteCodeGuard;

    internal static readonly string UpsertProtectionPgSql =
        "INSERT INTO OBJECT_PROTECTION (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) "
        + "SELECT @tenantId, @tableId, @col, @protectionClass, @maskCategory, @source, @by, @at WHERE NOT (" + Blocker + ") "
        + "ON CONFLICT (tenant_id, table_id, column_name) DO UPDATE SET protection_class = EXCLUDED.protection_class, mask_category = EXCLUDED.mask_category, source = EXCLUDED.source, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at "
        + "WHERE " + RankOf("OBJECT_PROTECTION") + " <= @rank AND " + OwnSourceKeep("OBJECT_PROTECTION");

    internal static readonly string UpsertProtectionSsSql =
        "MERGE OBJECT_PROTECTION WITH (HOLDLOCK) AS t "
        + "USING (SELECT @tenantId AS tenant_id, @tableId AS table_id, @col AS column_name WHERE NOT (" + Blocker + ")) AS s "
        + "ON t.tenant_id = s.tenant_id AND t.table_id = s.table_id AND t.column_name = s.column_name "
        + "WHEN MATCHED AND " + RankOf("t") + " <= @rank AND " + OwnSourceKeep("t") + " THEN UPDATE SET protection_class = @protectionClass, mask_category = @maskCategory, source = @source, updated_by = @by, updated_at = @at "
        + "WHEN NOT MATCHED THEN INSERT (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) VALUES (@tenantId, @tableId, @col, @protectionClass, @maskCategory, @source, @by, @at);";

    internal static readonly string DeleteProtectionSql =
        "DELETE FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name = @col AND " + RankOf("OBJECT_PROTECTION") + " <= @rank AND NOT (" + Blocker + ") AND (@ownOnly = 0 OR source = @source)";

    // Table protection (the table row has column_name = ''). Column rows never block a table write, so none of these statements carries
    // the blocker predicate; the rank guard and the own-source keep sit on the conflicting or matched row itself.
    internal const string LockTablePgSql = "SELECT id FROM TABLES WHERE id = @tableId FOR UPDATE";
    internal const string LockTableSsSql = "SELECT id FROM TABLES WITH (UPDLOCK, HOLDLOCK, ROWLOCK) WHERE id = @tableId";

    internal const string ReadColumnOverridesSql =
        "SELECT column_name, protection_class FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name <> '' AND protection_class IS NOT NULL ORDER BY column_name";

    internal static readonly string UpsertTableProtectionPgSql =
        "INSERT INTO OBJECT_PROTECTION (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) "
        + "VALUES (@tenantId, @tableId, '', @protectionClass, @maskCategory, @source, @by, @at) "
        + "ON CONFLICT (tenant_id, table_id, column_name) DO UPDATE SET protection_class = EXCLUDED.protection_class, mask_category = EXCLUDED.mask_category, source = EXCLUDED.source, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at "
        + "WHERE " + RankOf("OBJECT_PROTECTION") + " <= @rank AND " + OwnSourceKeep("OBJECT_PROTECTION");

    internal static readonly string UpsertTableProtectionSsSql =
        "MERGE OBJECT_PROTECTION WITH (HOLDLOCK) AS t "
        + "USING (SELECT @tenantId AS tenant_id, @tableId AS table_id, '' AS column_name) AS s "
        + "ON t.tenant_id = s.tenant_id AND t.table_id = s.table_id AND t.column_name = s.column_name "
        + "WHEN MATCHED AND " + RankOf("t") + " <= @rank AND " + OwnSourceKeep("t") + " THEN UPDATE SET protection_class = @protectionClass, mask_category = @maskCategory, source = @source, updated_by = @by, updated_at = @at "
        + "WHEN NOT MATCHED THEN INSERT (tenant_id, table_id, column_name, protection_class, mask_category, source, updated_by, updated_at) VALUES (@tenantId, @tableId, '', @protectionClass, @maskCategory, @source, @by, @at);";

    /// <summary>Removes the table row (back to the container default) when the writer outranks or equals its source.</summary>
    internal static readonly string DeleteTableProtectionSql =
        "DELETE FROM OBJECT_PROTECTION WHERE tenant_id = @tenantId AND table_id = @tableId AND column_name = '' AND " + RankOf("OBJECT_PROTECTION") + " <= @rank AND " + OwnSourceKeep("OBJECT_PROTECTION");

    /// <summary>Protection class order of the class column of <paramref name="alias"/> (unknown values rank as CONFIDENTIAL, like the parser).</summary>
    internal static string ClassRankOf(string alias) =>
        "CASE UPPER(" + alias + ".protection_class) WHEN 'PUBLIC' THEN 0 WHEN 'INTERNAL' THEN 1 WHEN 'CONFIDENTIAL' THEN 2 WHEN 'SECRET' THEN 3 ELSE 2 END";

    /// <summary>
    /// Guard of the redundant column cleanup: only a row the writer outranks (and, for an automated writer, only rows of its own source),
    /// and only while the override is still redundant (class not above the declared table class). Evaluated by the statement itself.
    /// </summary>
    internal static readonly string TableCleanupGuard =
        " AND " + RankOf("OBJECT_PROTECTION") + " <= @rank AND (@ownOnly = 0 OR source = @source)"
        + " AND protection_class IS NOT NULL AND " + ClassRankOf("OBJECT_PROTECTION") + " <= @declared";

    internal static readonly string ClearRedundantColumnClassSql = GovernanceDomainStore.ClearColumnClassSql + TableCleanupGuard;

    internal static readonly string DeleteRedundantColumnProtectionSql = GovernanceDomainStore.DeleteEmptyColumnProtectionSql + TableCleanupGuard;

    /// <summary>Every statement that writes a row (the dry-run and precedence tests assert the shared rank expression and the blocker on each).</summary>
    internal static IReadOnlyList<string> AllWriteStatements(bool sqlServer) =>
    [
        sqlServer ? UpsertCodeSsSql : UpsertCodePgSql,
        DeleteCodeSql,
        DeleteCodesNotInPrefix + DeleteCodesGuardSuffix,
        sqlServer ? UpsertProtectionSsSql : UpsertProtectionPgSql,
        DeleteProtectionSql
    ];

    /// <summary>Every statement of the table protection write: none carries the column blocker; each carries the rank guard.</summary>
    internal static IReadOnlyList<string> AllTableWriteStatements(bool sqlServer) =>
    [
        sqlServer ? UpsertTableProtectionSsSql : UpsertTableProtectionPgSql,
        DeleteTableProtectionSql,
        ClearRedundantColumnClassSql,
        DeleteRedundantColumnProtectionSql
    ];
}
