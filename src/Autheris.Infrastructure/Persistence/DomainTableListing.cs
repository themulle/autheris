namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Products;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>Reads of the tables assigned to governance domains: id and identifier lists, the keyset page of one domain, and the tables whose owner grants differ from the domain owner.</summary>
internal static class DomainTableListing
{
    private static readonly string UnassignedId = Guid.Empty.ToString("D");

    internal const string ListDomainTableIdsPgSql = "SELECT table_id FROM GOVERNANCE_DOMAIN_TABLES WHERE domain_id = @domainId ORDER BY table_id LIMIT @limit";
    internal const string ListDomainTableIdsSsSql = "SELECT table_id FROM GOVERNANCE_DOMAIN_TABLES WHERE domain_id = @domainId ORDER BY table_id OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY";
    internal const string ListDomainTablesPgSql = "SELECT t.source_name, t.schema_name, t.table_name FROM GOVERNANCE_DOMAIN_TABLES dt INNER JOIN TABLES t ON t.id = dt.table_id WHERE dt.domain_id = @domainId ORDER BY dt.table_id LIMIT @limit";
    internal const string ListDomainTablesSsSql = "SELECT t.source_name, t.schema_name, t.table_name FROM GOVERNANCE_DOMAIN_TABLES dt INNER JOIN TABLES t ON t.id = dt.table_id WHERE dt.domain_id = @domainId ORDER BY dt.table_id OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY";
    internal const string ListDomainTablesPagePgSql = "SELECT dt.table_id, t.source_name, t.schema_name, t.table_name FROM GOVERNANCE_DOMAIN_TABLES dt INNER JOIN TABLES t ON t.id = dt.table_id WHERE dt.domain_id = @domainId AND dt.table_id > @afterId ORDER BY dt.table_id LIMIT @limit";
    internal const string ListDomainTablesPageSsSql = "SELECT dt.table_id, t.source_name, t.schema_name, t.table_name FROM GOVERNANCE_DOMAIN_TABLES dt INNER JOIN TABLES t ON t.id = dt.table_id WHERE dt.domain_id = @domainId AND dt.table_id > @afterId ORDER BY dt.table_id OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY";
    // Tables whose owner grants disagree with the stored owner of their domain (see OwnerGrantMismatchSql). A table without an assignment belongs
    // to the Unassigned domain and has no owner, so a grant left on a table of a deleted domain is found too; product tables are left out.
    private static readonly string OwnerGrantMismatchFrom =
        "SELECT t.id, t.source_name, t.schema_name, t.table_name, COALESCE(dt.domain_id, @unassignedId) FROM TABLES t LEFT JOIN GOVERNANCE_DOMAIN_TABLES dt ON dt.table_id = t.id LEFT JOIN GOVERNANCE_DOMAINS d ON d.id = dt.domain_id " +
        "WHERE t.id > @afterId AND t.source_name NOT IN (@productsSource, @semanticSource) AND t.object_kind <> @semanticKind AND " +
        OwnerGrantMismatchSql.Condition("t.id", "(CASE WHEN d.id IS NULL OR d.id = @unassignedId THEN NULL ELSE d.owner_group_sid END)") + " ORDER BY t.id";
    internal static readonly string ListOwnerGrantMismatchesPgSql = OwnerGrantMismatchFrom + " LIMIT @limit";
    internal static readonly string ListOwnerGrantMismatchesSsSql = OwnerGrantMismatchFrom + " OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY";

    public static async Task<IReadOnlyList<Guid>> ListIdsAsync(IGovernanceSqlDialect dialect, Guid domainId, int limit, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        await using var conn = await OpenAsync(dialect, ct).ConfigureAwait(false);
        await using var cmd = Cmd(
            conn, null, dialect.SelectSql(ListDomainTableIdsPgSql, ListDomainTableIdsSsSql),
            ("@domainId", domainId.ToString("D"), null),
            ("@limit", Math.Min(limit, IGovernanceDomainRepository.MaxPageSize * 10), DbType.Int32));
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var ids = new List<Guid>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (Guid.TryParse(reader.GetString(0), out var id))
            {
                ids.Add(id);
            }
        }

        return ids;
    }

    public static async Task<IReadOnlyList<TableIdentifier>> ListTablesAsync(IGovernanceSqlDialect dialect, Guid domainId, int limit, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        await using var conn = await OpenAsync(dialect, ct).ConfigureAwait(false);
        await using var cmd = Cmd(
            conn, null, dialect.SelectSql(ListDomainTablesPgSql, ListDomainTablesSsSql),
            ("@domainId", domainId.ToString("D"), null),
            ("@limit", Math.Min(limit, IGovernanceDomainRepository.MaxPageSize * 10), DbType.Int32));
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var tables = new List<TableIdentifier>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (TableIdentifier.TryCreate(reader.GetString(0), reader.GetString(1), reader.GetString(2), out var table))
            {
                tables.Add(table);
            }
        }

        return tables;
    }

    public static async Task<IReadOnlyList<DomainTableRef>> ListPageAsync(IGovernanceSqlDialect dialect, Guid domainId, Guid? afterTableId, int limit, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        await using var conn = await OpenAsync(dialect, ct).ConfigureAwait(false);
        await using var cmd = Cmd(
            conn, null, dialect.SelectSql(ListDomainTablesPagePgSql, ListDomainTablesPageSsSql),
            ("@domainId", domainId.ToString("D"), null),
            ("@afterId", afterTableId is { } after ? after.ToString("D") : string.Empty, null),
            ("@limit", Math.Min(limit, IGovernanceDomainRepository.MaxPageSize), DbType.Int32));
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var tables = new List<DomainTableRef>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (Guid.TryParse(reader.GetString(0), out var id) &&
                TableIdentifier.TryCreate(reader.GetString(1), reader.GetString(2), reader.GetString(3), out var table))
            {
                tables.Add(new DomainTableRef(id, table));
            }
        }

        return tables;
    }

    public static async Task<IReadOnlyList<OwnerGrantCandidate>> ListOwnerGrantMismatchesAsync(IGovernanceSqlDialect dialect, Guid? afterTableId, int limit, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        await using var conn = await OpenAsync(dialect, ct).ConfigureAwait(false);
        await using var cmd = Cmd(
            conn, null, dialect.SelectSql(ListOwnerGrantMismatchesPgSql, ListOwnerGrantMismatchesSsSql),
            ("@afterId", afterTableId is { } after ? after.ToString("D") : string.Empty, null),
            ("@unassignedId", UnassignedId, null),
            ("@productsSource", ProductSource.Name, null),
            ("@semanticSource", SemanticVirtualTables.Domain, null),
            ("@semanticKind", "semantic_model", null),
            ("@limit", Math.Min(limit, IGovernanceDomainRepository.MaxPageSize), DbType.Int32));
        foreach (var (name, value, type) in OwnerGrantMismatchSql.Parameters())
        {
            cmd.AddBound(name, value, type);
        }

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var found = new List<OwnerGrantCandidate>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (Guid.TryParse(reader.GetString(0), out var id)
                && Guid.TryParse(reader.GetString(4), out var domainId)
                && TableIdentifier.TryCreate(reader.GetString(1), reader.GetString(2), reader.GetString(3), out var table))
            {
                found.Add(new OwnerGrantCandidate(id, table, domainId));
            }
        }

        return found;
    }

    private static async Task<DbConnection> OpenAsync(IGovernanceSqlDialect dialect, CancellationToken ct)
    {
        var conn = dialect.CreateConnection();
        try { await conn.OpenGovernanceAsync(ct).ConfigureAwait(false); return conn; }
        catch { await conn.DisposeAsync().ConfigureAwait(false); throw; }
    }

    private static DbCommand Cmd(DbConnection conn, DbTransaction? tx, string sql, params (string Name, object? Value, DbType? Type)[] parameters)
    {
        var cmd = conn.CreateGovernanceCommand(tx, sql);
        foreach (var (name, value, type) in parameters)
        {
            cmd.AddBound(name, value, type);
        }

        return cmd;
    }
}
