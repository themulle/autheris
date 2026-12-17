namespace Autheris.Infrastructure.Persistence.Procedures;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// PostgreSQL and SQL Server persistence for Git-synchronized <c>*.proc.yaml</c> procedure declarations
/// (<c>procedure_definitions</c> / <c>dbo.PROCEDURE_DEFINITIONS</c>).
/// </summary>
public sealed class ProcedureDefinitionStore(
    IGovernanceDbSession repository,
    IGovernanceSqlDialect dialect) : IProcedureDefinitionRepository
{
    private const string Columns =
        "name, yaml_content, yaml_hash, ddl_hash, product_schema, product_name, " +
        "procedure_name, data_source, origin, state, commit_sha, created_at, updated_at";

    private const string PgTable = "procedure_definitions";
    private const string SsTable = "dbo.PROCEDURE_DEFINITIONS";

    private const string PgGetSql =
        "SELECT " + Columns + " FROM " + PgTable + " WHERE name = @name";
    private const string SsGetSql =
        "SELECT " + Columns + " FROM " + SsTable + " WHERE name = @name";

    private const string PgListActiveSql =
        "SELECT " + Columns + " FROM " + PgTable + " WHERE state = @state ORDER BY name";
    private const string SsListActiveSql =
        "SELECT " + Columns + " FROM " + SsTable + " WHERE state = @state ORDER BY name";

    // name is the key; created_at is written on insert only.
    private static readonly GovernanceUpsertColumn[] UpsertColumns =
    [
        GovernanceUpsertColumn.Key("name", "@name"),
        new("yaml_content", "@yamlContent"),
        new("yaml_hash", "@yamlHash"),
        new("ddl_hash", "@ddlHash"),
        new("product_schema", "@productSchema"),
        new("product_name", "@productName"),
        new("procedure_name", "@procedureName"),
        new("data_source", "@dataSource"),
        new("origin", "@origin"),
        new("state", "@state"),
        new("commit_sha", "@commitSha"),
        GovernanceUpsertColumn.InsertOnly("created_at", "@createdAt"),
        new("updated_at", "@updatedAt"),
    ];

    private const string PgDeactivateSql =
        "UPDATE " + PgTable + " SET state = @state, commit_sha = @commitSha, updated_at = @updatedAt " +
        "WHERE product_schema = @productSchema AND product_name = @productName";

    private const string SsDeactivateSql =
        "UPDATE " + SsTable + " SET state = @state, commit_sha = @commitSha, updated_at = @updatedAt " +
        "WHERE product_schema = @productSchema AND product_name = @productName";

    private const string PgDeleteSql =
        "DELETE FROM " + PgTable + " WHERE name = @name";

    private const string SsDeleteSql =
        "DELETE FROM " + SsTable + " WHERE name = @name";

    private readonly IGovernanceDbSession _repo = repository ?? throw new ArgumentNullException(nameof(repository));
    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));
    private readonly string _upsertSql = (dialect ?? throw new ArgumentNullException(nameof(dialect))).UpsertBound(GovernanceTable.ProcedureDefinitions, UpsertColumns);

    private bool IsSqlServer => _dialect is SqlServerGovernanceDialect;

    public async Task<SyncedProcedureDefinition?> GetAsync(string name, CancellationToken ct = default)
    {
        var normalizedName = Normalize(name);
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, IsSqlServer ? SsGetSql : PgGetSql);
        cmd.AddBound("@name", normalizedName);
        await using var reader = await _repo.ExecuteReaderAsync(cmd, "Governance.Procedures.Get", ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadRow(reader) : null;
    }

    public async Task<IReadOnlyList<SyncedProcedureDefinition>> ListActiveAsync(CancellationToken ct = default)
    {
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, IsSqlServer ? SsListActiveSql : PgListActiveSql);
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
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, _upsertSql);
        BindUpsert(cmd, definition);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task DeactivateByProductAsync(
        string productSchema,
        string productName,
        string commitSha,
        DateTimeOffset updatedAt,
        CancellationToken ct = default)
    {
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, IsSqlServer ? SsDeactivateSql : PgDeactivateSql);
        cmd.AddBound("@state", SyncedProcedureStates.Retired);
        cmd.AddBound("@commitSha", commitSha);
        cmd.AddBound("@updatedAt", updatedAt.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@productSchema", Normalize(productSchema));
        cmd.AddBound("@productName", Normalize(productName));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task DeleteAsync(string name, CancellationToken ct = default)
    {
        var normalizedName = Normalize(name);
        await using var conn = await _repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, IsSqlServer ? SsDeleteSql : PgDeleteSql);
        cmd.AddBound("@name", normalizedName);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static void BindUpsert(DbCommand cmd, SyncedProcedureDefinition definition)
    {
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
        Name: reader.GetString(0),
        YamlContent: reader.GetString(1),
        YamlHash: reader.GetString(2),
        DdlHash: ConsentWorkflowSql.ReadOptionalString(reader, 3),
        ProductSchema: reader.GetString(4),
        ProductName: reader.GetString(5),
        ProcedureName: reader.GetString(6),
        DataSource: reader.GetString(7),
        Origin: reader.GetString(8),
        State: reader.GetString(9),
        CommitSha: reader.GetString(10),
        CreatedAt: ConsentWorkflowSql.ReadOptionalTimestamp(reader, 11) ?? DateTimeOffset.UnixEpoch,
        UpdatedAt: ConsentWorkflowSql.ReadOptionalTimestamp(reader, 12) ?? DateTimeOffset.UnixEpoch);

    private static string Normalize(string value) =>
        string.IsNullOrWhiteSpace(value)
            ? throw new ArgumentException("Identifier must not be empty.", nameof(value))
            : value.Trim().ToLowerInvariant();
}
