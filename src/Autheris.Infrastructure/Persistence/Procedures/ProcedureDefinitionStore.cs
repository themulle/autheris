namespace Autheris.Infrastructure.Persistence.Procedures;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// PostgreSQL and SQL Server persistence for Git-synchronized <c>*.proc.yaml</c> procedure declarations
/// (<c>procedure_definitions</c> / <c>dbo.PROCEDURE_DEFINITIONS</c>).
/// </summary>
public sealed class ProcedureDefinitionStore(
    GovernanceRepository repository,
    IGovernanceSqlDialect dialect) : IProcedureDefinitionRepository
{
    private const string Columns =
        "tenant_id, name, yaml_content, yaml_hash, ddl_hash, product_schema, product_name, " +
        "procedure_name, data_source, origin, state, commit_sha, created_at, updated_at";

    private const string PgTable = "procedure_definitions";
    private const string SsTable = "dbo.PROCEDURE_DEFINITIONS";

    private const string PgGetSql =
        "SELECT " + Columns + " FROM " + PgTable + " WHERE tenant_id = @tenantId AND name = @name";
    private const string SsGetSql =
        "SELECT " + Columns + " FROM " + SsTable + " WHERE tenant_id = @tenantId AND name = @name";

    private const string PgListActiveSql =
        "SELECT " + Columns + " FROM " + PgTable + " WHERE state = @state ORDER BY tenant_id, name";
    private const string SsListActiveSql =
        "SELECT " + Columns + " FROM " + SsTable + " WHERE state = @state ORDER BY tenant_id, name";

    private const string PgUpsertSql =
        "INSERT INTO " + PgTable + " (" + Columns + ") " +
        "VALUES (@tenantId, @name, @yamlContent, @yamlHash, @ddlHash, @productSchema, @productName, " +
        "@procedureName, @dataSource, @origin, @state, @commitSha, @createdAt, @updatedAt) " +
        "ON CONFLICT (tenant_id, name) DO UPDATE SET " +
        "yaml_content = EXCLUDED.yaml_content, yaml_hash = EXCLUDED.yaml_hash, ddl_hash = EXCLUDED.ddl_hash, " +
        "product_schema = EXCLUDED.product_schema, product_name = EXCLUDED.product_name, " +
        "procedure_name = EXCLUDED.procedure_name, data_source = EXCLUDED.data_source, " +
        "origin = EXCLUDED.origin, state = EXCLUDED.state, commit_sha = EXCLUDED.commit_sha, " +
        "updated_at = EXCLUDED.updated_at";

    private const string SsUpdateSql =
        "UPDATE " + SsTable + " SET " +
        "yaml_content = @yamlContent, yaml_hash = @yamlHash, ddl_hash = @ddlHash, " +
        "product_schema = @productSchema, product_name = @productName, " +
        "procedure_name = @procedureName, data_source = @dataSource, " +
        "origin = @origin, state = @state, commit_sha = @commitSha, updated_at = @updatedAt " +
        "WHERE tenant_id = @tenantId AND name = @name";

    private const string SsInsertSql =
        "INSERT INTO " + SsTable + " (" + Columns + ") " +
        "VALUES (@tenantId, @name, @yamlContent, @yamlHash, @ddlHash, @productSchema, @productName, " +
        "@procedureName, @dataSource, @origin, @state, @commitSha, @createdAt, @updatedAt)";

    private const string PgDeactivateSql =
        "UPDATE " + PgTable + " SET state = @state, commit_sha = @commitSha, updated_at = @updatedAt " +
        "WHERE tenant_id = @tenantId AND product_schema = @productSchema AND product_name = @productName";

    private const string SsDeactivateSql =
        "UPDATE " + SsTable + " SET state = @state, commit_sha = @commitSha, updated_at = @updatedAt " +
        "WHERE tenant_id = @tenantId AND product_schema = @productSchema AND product_name = @productName";

    private const string PgDeleteSql =
        "DELETE FROM " + PgTable + " WHERE tenant_id = @tenantId AND name = @name";

    private const string SsDeleteSql =
        "DELETE FROM " + SsTable + " WHERE tenant_id = @tenantId AND name = @name";

    private readonly GovernanceRepository _repo = repository ?? throw new ArgumentNullException(nameof(repository));
    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    private bool IsSqlServer => _dialect is SqlServerGovernanceDialect;

    public async Task<SyncedProcedureDefinition?> GetAsync(TenantId tenantId, string name, CancellationToken ct = default)
    {
        var tenant = RequireTenant(tenantId);
        var normalizedName = Normalize(name);
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = _repo.CreateProductCommand(conn, null, IsSqlServer ? SsGetSql : PgGetSql);
        cmd.AddBound("@tenantId", tenant);
        cmd.AddBound("@name", normalizedName);
        await using var reader = await _repo.ExecuteReaderAsync(cmd, "Governance.Procedures.Get", ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadRow(reader) : null;
    }

    public async Task<IReadOnlyList<SyncedProcedureDefinition>> ListActiveAsync(CancellationToken ct = default)
    {
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = _repo.CreateProductCommand(conn, null, IsSqlServer ? SsListActiveSql : PgListActiveSql);
        cmd.AddBound("@state", SyncedProcedureStates.Active);
        var items = new List<SyncedProcedureDefinition>();
        await using var reader = await _repo.ExecuteReaderAsync(cmd, "Governance.Procedures.ListActive", ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(ReadRow(reader));
        }

        return items;
    }

    public async Task UpsertAsync(SyncedProcedureDefinition definition, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        var tenant = RequireTenant(definition.TenantId);
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        if (!IsSqlServer)
        {
            await using var cmd = _repo.CreateProductCommand(conn, null, PgUpsertSql);
            BindUpsert(cmd, tenant, definition);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return;
        }

        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await using (var update = _repo.CreateProductCommand(conn, tx, SsUpdateSql))
        {
            BindUpsert(update, tenant, definition);
            var affected = await update.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            if (affected == 0)
            {
                await using var insert = _repo.CreateProductCommand(conn, tx, SsInsertSql);
                BindUpsert(insert, tenant, definition);
                await insert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    public async Task DeactivateByProductAsync(
        TenantId tenantId,
        string productSchema,
        string productName,
        string commitSha,
        DateTimeOffset updatedAt,
        CancellationToken ct = default)
    {
        var tenant = RequireTenant(tenantId);
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = _repo.CreateProductCommand(conn, null, IsSqlServer ? SsDeactivateSql : PgDeactivateSql);
        cmd.AddBound("@state", SyncedProcedureStates.Retired);
        cmd.AddBound("@commitSha", commitSha);
        cmd.AddBound("@updatedAt", updatedAt.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@tenantId", tenant);
        cmd.AddBound("@productSchema", Normalize(productSchema));
        cmd.AddBound("@productName", Normalize(productName));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task DeleteAsync(TenantId tenantId, string name, CancellationToken ct = default)
    {
        var tenant = RequireTenant(tenantId);
        var normalizedName = Normalize(name);
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = _repo.CreateProductCommand(conn, null, IsSqlServer ? SsDeleteSql : PgDeleteSql);
        cmd.AddBound("@tenantId", tenant);
        cmd.AddBound("@name", normalizedName);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static void BindUpsert(DbCommand cmd, string tenant, SyncedProcedureDefinition definition)
    {
        cmd.AddBound("@tenantId", tenant);
        cmd.AddBound("@name", Normalize(definition.Name));
        cmd.AddBound("@yamlContent", definition.YamlContent);
        cmd.AddBound("@yamlHash", definition.YamlHash);
        cmd.AddBound("@ddlHash", (object?)definition.DdlHash ?? DBNull.Value);
        cmd.AddBound("@productSchema", Normalize(definition.ProductSchema));
        cmd.AddBound("@productName", Normalize(definition.ProductName));
        cmd.AddBound("@procedureName", definition.ProcedureName);
        cmd.AddBound("@dataSource", definition.DataSource);
        cmd.AddBound("@origin", definition.Origin);
        cmd.AddBound("@state", definition.State);
        cmd.AddBound("@commitSha", definition.CommitSha);
        cmd.AddBound("@createdAt", definition.CreatedAt.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@updatedAt", definition.UpdatedAt.ToUniversalTime(), DbType.DateTimeOffset);
    }

    private static SyncedProcedureDefinition ReadRow(DbDataReader reader) => new(
        TenantId: StoredTenant.Parse(reader.GetString(0)),
        Name: reader.GetString(1),
        YamlContent: reader.GetString(2),
        YamlHash: reader.GetString(3),
        DdlHash: ConsentWorkflowSql.ReadOptionalString(reader, 4),
        ProductSchema: reader.GetString(5),
        ProductName: reader.GetString(6),
        ProcedureName: reader.GetString(7),
        DataSource: reader.GetString(8),
        Origin: reader.GetString(9),
        State: reader.GetString(10),
        CommitSha: reader.GetString(11),
        CreatedAt: ConsentWorkflowSql.ReadOptionalTimestamp(reader, 12) ?? DateTimeOffset.UnixEpoch,
        UpdatedAt: ConsentWorkflowSql.ReadOptionalTimestamp(reader, 13) ?? DateTimeOffset.UnixEpoch);

    private static string RequireTenant(TenantId tenant) =>
        TenantId.TryParse(TenantScope.RequireTenant(tenant, "PROCEDURE_DEFINITIONS").Value, out var valid)
            ? valid.Value
            : throw new ArgumentException("A valid non-reserved TenantId is required.", nameof(tenant));

    private static string Normalize(string value) =>
        string.IsNullOrWhiteSpace(value)
            ? throw new ArgumentException("Identifier must not be empty.", nameof(value))
            : value.Trim().ToLowerInvariant();
}
