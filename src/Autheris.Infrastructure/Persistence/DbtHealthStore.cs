namespace Autheris.Infrastructure.Persistence;

using System.Data;
using System.Data.Common;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// The dbt columns of <c>TABLE_CATALOG_SETTINGS</c> (governance step 0013). The rows of one write travel as one bound JSON parameter and are joined
/// with the catalog by their natural key; a table the catalog does not know is not stored. The metadata overlay (<see cref="DatasetCatalogStore"/>)
/// reads the state with every metadata read, so no cache has to be invalidated.
/// </summary>
public sealed class DbtHealthStore(IGovernanceSqlDialect dialect, TimeProvider time) : IDbtHealthStore
{
    internal const string ReadHealthSql =
        "SELECT t.source_name, t.schema_name, t.table_name, s.dbt_health_status, s.dbt_health_json FROM TABLE_CATALOG_SETTINGS s JOIN TABLES t ON t.id = s.table_id WHERE s.dbt_health_status IS NOT NULL";
    internal const string ReadModelsSql =
        "SELECT t.source_name, t.schema_name, t.table_name, s.dbt_model_json FROM TABLE_CATALOG_SETTINGS s JOIN TABLES t ON t.id = s.table_id WHERE s.dbt_model_json IS NOT NULL";
    internal const string ClearHealthSql = "UPDATE TABLE_CATALOG_SETTINGS SET dbt_health_status = NULL, dbt_health_json = NULL WHERE dbt_health_status IS NOT NULL";
    internal const string ClearOneHealthSql =
        ClearHealthSql + " AND table_id IN (SELECT id FROM TABLES WHERE LOWER(source_name) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table))";
    internal const string ClearModelsSql = "UPDATE TABLE_CATALOG_SETTINGS SET dbt_model_json = NULL WHERE dbt_model_json IS NOT NULL";

    private const string OfCatalog = " JOIN TABLES t ON LOWER(t.source_name) = LOWER(r.source_name) AND LOWER(t.schema_name) = LOWER(r.schema_name) AND LOWER(t.table_name) = LOWER(r.table_name)";
    private const string RowsPg = "jsonb_to_recordset(CAST(@rows AS jsonb)) AS r(source_name text, schema_name text, table_name text, status smallint, json text)";
    private const string RowsSs = "OPENJSON(@rows) WITH (source_name NVARCHAR(MAX), schema_name NVARCHAR(MAX), table_name NVARCHAR(MAX), status SMALLINT, json NVARCHAR(MAX)) AS r";

    internal const string WriteHealthPg =
        "INSERT INTO TABLE_CATALOG_SETTINGS (table_id, updated_by, updated_at, dbt_health_status, dbt_health_json) SELECT t.id, @by, @now, r.status, r.json FROM " + RowsPg + OfCatalog +
        " ON CONFLICT (table_id) DO UPDATE SET dbt_health_status = EXCLUDED.dbt_health_status, dbt_health_json = EXCLUDED.dbt_health_json";
    internal const string WriteModelsPg =
        "INSERT INTO TABLE_CATALOG_SETTINGS (table_id, updated_by, updated_at, dbt_model_json) SELECT t.id, @by, @now, r.json FROM " + RowsPg + OfCatalog +
        " ON CONFLICT (table_id) DO UPDATE SET dbt_model_json = EXCLUDED.dbt_model_json";
    internal const string WriteHealthSs =
        "MERGE TABLE_CATALOG_SETTINGS WITH (HOLDLOCK) AS s USING (SELECT t.id, r.status, r.json FROM " + RowsSs + OfCatalog + ") AS n ON s.table_id = n.id " +
        "WHEN MATCHED THEN UPDATE SET dbt_health_status = n.status, dbt_health_json = n.json " +
        "WHEN NOT MATCHED THEN INSERT (table_id, updated_by, updated_at, dbt_health_status, dbt_health_json) VALUES (n.id, @by, @now, n.status, n.json);";
    internal const string WriteModelsSs =
        "MERGE TABLE_CATALOG_SETTINGS WITH (HOLDLOCK) AS s USING (SELECT t.id, r.json FROM " + RowsSs + OfCatalog + ") AS n ON s.table_id = n.id " +
        "WHEN MATCHED THEN UPDATE SET dbt_model_json = n.json " +
        "WHEN NOT MATCHED THEN INSERT (table_id, updated_by, updated_at, dbt_model_json) VALUES (n.id, @by, @now, n.json);";

    private const string Actor = "system:dbt";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));

    private sealed record HealthDetail(IReadOnlyList<DbtTestFailure> Failures, DateTimeOffset EvaluatedAt);

    private sealed record ModelDetail(string UniqueId, IReadOnlyList<string> Tests);

    public Task<IReadOnlyList<DbtHealthState>> ReadHealthAsync(CancellationToken ct = default) => ReadAsync(ReadHealthSql, static (table, reader) =>
    {
        var detail = JsonSerializer.Deserialize<HealthDetail>(reader.GetString(4), Json)!;
        return new DbtHealthState(table, (DbtModelHealthStatus)Convert.ToInt32(reader.GetValue(3), System.Globalization.CultureInfo.InvariantCulture), detail.Failures, detail.EvaluatedAt);
    }, ct);

    public Task<IReadOnlyList<DbtModelTests>> ReadModelsAsync(CancellationToken ct = default) => ReadAsync(ReadModelsSql, static (table, reader) =>
    {
        var detail = JsonSerializer.Deserialize<ModelDetail>(reader.GetString(3), Json)!;
        return new DbtModelTests(detail.UniqueId, table, detail.Tests);
    }, ct);

    public Task WriteHealthAsync(IReadOnlyCollection<DbtHealthState> states, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(states);
        return WriteAsync(null, _dialect.Select(WriteHealthPg, WriteHealthSs), states.Select(s => (s.Table, (int)s.Status, JsonSerializer.Serialize(new HealthDetail(s.ActiveFailures, s.LastEvaluatedAt), Json))), ct);
    }

    public Task ReplaceModelsAsync(IReadOnlyCollection<DbtModelTests> models, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(models);
        return WriteAsync(ClearModelsSql, _dialect.Select(WriteModelsPg, WriteModelsSs), models.Select(m => (m.Table, 0, JsonSerializer.Serialize(new ModelDetail(m.UniqueId, m.Tests), Json))), ct);
    }

    public async Task ClearHealthAsync(TableIdentifier? table, CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, table is null ? ClearHealthSql : ClearOneHealthSql);
        if (table is { } one)
        {
            cmd.AddBound("@domain", one.Domain);
            cmd.AddBound("@schema", one.Schema);
            cmd.AddBound("@table", one.TableName);
        }

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private async Task WriteAsync(string? clear, string write, IEnumerable<(TableIdentifier Table, int Status, string Json)> rows, CancellationToken ct)
    {
        // one row per table of the catalog, which ignores letter case
        var distinct = rows.GroupBy(static r => r.Table.ToString(), StringComparer.OrdinalIgnoreCase).Select(static g => g.Last())
            .Select(static r => new { source_name = r.Table.Domain, schema_name = r.Table.Schema, table_name = r.Table.TableName, status = r.Status, json = r.Json }).ToList();
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        if (clear is not null)
        {
            await using var first = conn.CreateGovernanceCommand(tx, clear);
            await first.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        if (distinct.Count > 0)
        {
            await using var cmd = conn.CreateGovernanceCommand(tx, write);
            cmd.AddBound("@rows", JsonSerializer.Serialize(distinct), DbType.String);
            cmd.AddBound("@by", Actor);
            cmd.AddBoundTimestamp("@now", _time.GetUtcNow());
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    private async Task<IReadOnlyList<T>> ReadAsync<T>(string sql, Func<TableIdentifier, DbDataReader, T> map, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var result = new List<T>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            result.Add(map(new TableIdentifier(reader.GetString(0), reader.GetString(1), reader.GetString(2)), reader));
        }

        return result;
    }

    private async Task<DbConnection> OpenAsync(CancellationToken ct)
    {
        var conn = _dialect.CreateConnection();
        try
        {
            await conn.OpenGovernanceAsync(ct).ConfigureAwait(false);
            return conn;
        }
        catch
        {
            await conn.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
