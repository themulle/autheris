namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data.Common;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;

public partial class GovernanceRepository
{
    /// <summary>
    /// Rows that keep a catalog table alive: grants, permission requests, protections and write policies restrict the delete (their foreign
    /// keys have no cascade). They must be revoked or removed first; the delete never removes access decisions implicitly.
    /// </summary>
    private const string DependentGrantCountPgSql =
        "SELECT (SELECT COUNT(*) FROM CONSENTS WHERE table_id = @tid) + (SELECT COUNT(*) FROM CONSENT_REQUESTS WHERE table_id = @tid) + (SELECT COUNT(*) FROM TABLE_WRITE_POLICIES WHERE table_id = @tid)";

    private const string DependentGrantCountSqlServerSql =
        "SELECT (SELECT COUNT(*) FROM dbo.CONSENTS WHERE table_id = @tid) + (SELECT COUNT(*) FROM dbo.CONSENT_REQUESTS WHERE table_id = @tid) + (SELECT COUNT(*) FROM dbo.TABLE_WRITE_POLICIES WHERE table_id = @tid)";

    // Every child row of a catalog table, children before parents. The foreign keys cascade most of them; the explicit statements keep the
    // delete complete on both engines (relations restrict on both sides, because SQL Server allows one cascade path per table only).
    private static readonly string[] ChildDeletePgSql =
    [
        "DELETE FROM COLUMN_CLASSIFICATIONS WHERE table_column_id IN (SELECT id FROM TABLE_COLUMNS WHERE table_id = @tid)",
        "DELETE FROM COLUMN_MASK_OVERRIDES WHERE table_column_id IN (SELECT id FROM TABLE_COLUMNS WHERE table_id = @tid)",
        "DELETE FROM TABLE_RELATION_KEYS WHERE relation_id IN (SELECT id FROM TABLE_RELATIONS WHERE parent_table_id = @tid OR child_table_id = @tid)",
        "DELETE FROM TABLE_RELATIONS WHERE parent_table_id = @tid OR child_table_id = @tid",
        "DELETE FROM TABLE_INDEX_COLUMNS WHERE index_id IN (SELECT id FROM TABLE_INDEXES WHERE table_id = @tid)",
        "DELETE FROM TABLE_INDEXES WHERE table_id = @tid",
        "DELETE FROM TABLE_PRIMARY_KEY_COLUMNS WHERE table_id = @tid",
        "DELETE FROM TABLE_COLUMNS WHERE table_id = @tid",
        "DELETE FROM TABLE_TAGS WHERE table_id = @tid",
        "DELETE FROM TABLE_CATALOG_SETTINGS WHERE table_id = @tid",
        "DELETE FROM COLUMN_CATALOG_SETTINGS WHERE table_id = @tid",
        "DELETE FROM CATALOG_DISCOVERY_ARTIFACTS WHERE table_id = @tid",
        "DELETE FROM GOLDEN_QUERIES WHERE table_id = @tid",
        "DELETE FROM GOVERNANCE_DOMAIN_TABLES WHERE table_id = @tid",
        "DELETE FROM POLICY_EPOCHS WHERE table_id = @tid",
        "DELETE FROM TABLES WHERE id = @tid",
    ];

    private static readonly string[] ChildDeleteSqlServerSql =
    [
        "DELETE FROM dbo.COLUMN_CLASSIFICATIONS WHERE table_column_id IN (SELECT id FROM dbo.TABLE_COLUMNS WHERE table_id = @tid)",
        "DELETE FROM dbo.COLUMN_MASK_OVERRIDES WHERE table_column_id IN (SELECT id FROM dbo.TABLE_COLUMNS WHERE table_id = @tid)",
        "DELETE FROM dbo.TABLE_RELATION_KEYS WHERE relation_id IN (SELECT id FROM dbo.TABLE_RELATIONS WHERE parent_table_id = @tid OR child_table_id = @tid)",
        "DELETE FROM dbo.TABLE_RELATIONS WHERE parent_table_id = @tid OR child_table_id = @tid",
        "DELETE FROM dbo.TABLE_INDEX_COLUMNS WHERE index_id IN (SELECT id FROM dbo.TABLE_INDEXES WHERE table_id = @tid)",
        "DELETE FROM dbo.TABLE_INDEXES WHERE table_id = @tid",
        "DELETE FROM dbo.TABLE_PRIMARY_KEY_COLUMNS WHERE table_id = @tid",
        "DELETE FROM dbo.TABLE_COLUMNS WHERE table_id = @tid",
        "DELETE FROM dbo.TABLE_TAGS WHERE table_id = @tid",
        "DELETE FROM dbo.TABLE_CATALOG_SETTINGS WHERE table_id = @tid",
        "DELETE FROM dbo.COLUMN_CATALOG_SETTINGS WHERE table_id = @tid",
        "DELETE FROM dbo.CATALOG_DISCOVERY_ARTIFACTS WHERE table_id = @tid",
        "DELETE FROM dbo.GOLDEN_QUERIES WHERE table_id = @tid",
        "DELETE FROM dbo.GOVERNANCE_DOMAIN_TABLES WHERE table_id = @tid",
        "DELETE FROM dbo.POLICY_EPOCHS WHERE table_id = @tid",
        "DELETE FROM dbo.TABLES WHERE id = @tid",
    ];

    /// <summary>
    /// Deletes a catalog table with every child row in one transaction. Returns false (nothing deleted) when the table is unknown or when
    /// grants, permission requests, protections or write policies still reference it (fail closed: the table is kept).
    /// </summary>
    public async Task<bool> DeleteTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
    {
        var deleted = false;
        var isSqlServer = KeyDialect.Prefix.Length > 0;
        Autheris.Application.Catalog.CatalogVersion? newVersion = null;
        await using (var conn = await OpenConnectionAsync(ct).ConfigureAwait(false))
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            try
            {
                Guid? tableId = null;
                await using (var lookupCmd = conn.CreateCommand())
                {
                    lookupCmd.Transaction = tx;
                    lookupCmd.CommandText = KeyDialect.TableLookupSql;
                    lookupCmd.AddBound("@domain", table.Domain);
                    lookupCmd.AddBound("@schema", table.Schema);
                    lookupCmd.AddBound("@table", table.TableName);
                    var rawId = await CatalogNaturalKeyLookup.ReadSingleValueAsync(lookupCmd, ct).ConfigureAwait(false);
                    if (rawId is not null && Guid.TryParse(Convert.ToString(rawId, CultureInfo.InvariantCulture), out var parsedId))
                    {
                        tableId = parsedId;
                    }
                }

                if (!tableId.HasValue)
                {
                    await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                    return false;
                }

                var tableIdStr = tableId.Value.ToString("D");
                await using (var dependents = conn.CreateCommand())
                {
                    dependents.Transaction = tx;
                    dependents.CommandText = isSqlServer ? DependentGrantCountSqlServerSql : DependentGrantCountPgSql;
                    dependents.AddBound("@tid", tableIdStr);
                    var count = Convert.ToInt64(
                        await ExecuteScalarAsync(dependents, "Governance.Catalog.DeleteDependents", ct).ConfigureAwait(false),
                        CultureInfo.InvariantCulture);
                    dependents.CommandText = isSqlServer ? GovernanceDomainStore.CountProtectionsOfTableSsSql : GovernanceDomainStore.CountProtectionsOfTablePgSql;
                    count += Convert.ToInt64(
                        await ExecuteScalarAsync(dependents, "Governance.Catalog.DeleteProtections", ct).ConfigureAwait(false),
                        CultureInfo.InvariantCulture);
                    if (count > 0)
                    {
                        await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                        LogCatalogNotice("The catalog table is still referenced by grants, requests, protections or write policies; it is kept.");
                        return false;
                    }
                }

                foreach (var sql in isSqlServer ? ChildDeleteSqlServerSql : ChildDeletePgSql)
                {
                    await ExecuteDeleteByTableIdAsync(conn, tx, sql, tableIdStr, ct).ConfigureAwait(false);
                }

                newVersion = await BumpCatalogVersionInternalAsync(conn, tx, 1, 0, ct).ConfigureAwait(false);
                await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
                deleted = true;
            }
            catch
            {
                await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                throw;
            }
        }

        if (deleted)
        {
            InvalidateTableMetadata(table.ToString().ToLowerInvariant());
            await InvalidateTableEpochAsync(table, ct).ConfigureAwait(false);
            if (newVersion.HasValue)
            {
                await PublishCatalogChangedEventAsync(newVersion.Value, ct).ConfigureAwait(false);
            }
        }

        return deleted;
    }

    private async Task ExecuteDeleteByTableIdAsync(
        DbConnection conn,
        DbTransaction tx,
        string sql,
        string tableId,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        cmd.AddBound("@tid", tableId);
        await ExecuteNonQueryAsync(cmd, "Governance.Catalog.DeleteChildRows", ct).ConfigureAwait(false);
    }
}
