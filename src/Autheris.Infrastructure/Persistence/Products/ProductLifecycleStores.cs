namespace Autheris.Infrastructure.Persistence.Products;

using System.Data;
using System.Data.Common;
using System.Globalization;
using Autheris.Application.Governance.ProductLifecycle;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Lifecycle, intake decisions, load history and refresh requests of data products (governance step 0011). The statements are the same on
/// both engines. The lifecycle is written only here: the product replace never touches it.
/// </summary>
public sealed class ProductLifecycleStore(IGovernanceSqlDialect dialect) : IProductLifecycleStore
{
    internal const string SetLifecycleSql =
        "UPDATE data_products SET lifecycle = @lifecycle, sunset_at = @sunset, replacement_schema = @schema, replacement_name = @name WHERE id = @id";

    internal const string InsertDecisionSql =
        "INSERT INTO data_product_intake_decisions (id, product_id, decision, reason, decided_by, decided_at) VALUES (@id, @productId, @decision, @reason, @decidedBy, @decidedAt)";

    private const string DecisionColumns = "id, product_id, decision, reason, decided_by, decided_at";
    private const string DecisionsFrom = " FROM data_product_intake_decisions WHERE product_id = @productId ORDER BY decided_at DESC, id";
    private const string ListDecisionsPgSql = "SELECT " + DecisionColumns + DecisionsFrom + " LIMIT @limit";
    private const string ListDecisionsSqlServerSql = "SELECT TOP (@limit) " + DecisionColumns + DecisionsFrom;

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    public async Task<bool> SetLifecycleAsync(Guid productId, DataProductLifecycle lifecycle, DateTimeOffset? sunsetAt, string? replacementSchema, string? replacementName, CancellationToken ct = default)
    {
        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, SetLifecycleSql);
        cmd.AddBound("@lifecycle", PersistedVocabularies.DataProductLifecycle.ToStored(lifecycle));
        cmd.AddBoundTimestamp("@sunset", sunsetAt);
        cmd.AddBound("@schema", replacementSchema, DbType.String);
        cmd.AddBound("@name", replacementName, DbType.String);
        cmd.AddBound("@id", productId.ToString("D"));
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    public async Task AddIntakeDecisionAsync(ProductIntakeDecision decision, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentException.ThrowIfNullOrWhiteSpace(decision.DecidedBy);
        if (decision.Reason is { Length: > 1024 } || decision.DecidedBy.Length > 256)
        {
            throw new ArgumentException("A decision field is too long.", nameof(decision));
        }

        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, InsertDecisionSql);
        cmd.AddBound("@id", decision.Id.ToString("D"));
        cmd.AddBound("@productId", decision.ProductId.ToString("D"));
        cmd.AddBound("@decision", PersistedVocabularies.ProductIntakeDecision.ToStored(decision.Decision));
        cmd.AddBound("@reason", decision.Reason, DbType.String);
        cmd.AddBound("@decidedBy", decision.DecidedBy);
        cmd.AddBoundTimestamp("@decidedAt", decision.DecidedAt);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<ProductIntakeDecision>> ListIntakeDecisionsAsync(Guid productId, int limit, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, _dialect.SelectSql(ListDecisionsPgSql, ListDecisionsSqlServerSql));
        cmd.AddBound("@productId", productId.ToString("D"));
        cmd.AddBound("@limit", Math.Min(limit, 500), DbType.Int32);
        var rows = new List<ProductIntakeDecision>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new ProductIntakeDecision(
                Guid.Parse(r.GetString(0)),
                Guid.Parse(r.GetString(1)),
                PersistedVocabularies.ProductIntakeDecision.FromStored(r.GetString(2)),
                r.IsDBNull(3) ? null : r.GetString(3),
                r.GetString(4),
                UtcTimestamp.Read(r, 5)));
        }

        return rows;
    }
}

/// <summary>Load history of data products (<c>data_product_load_runs</c>).</summary>
public sealed class ProductLoadRunStore(IGovernanceSqlDialect dialect) : IProductLoadRunStore
{
    internal const string InsertSql =
        "INSERT INTO data_product_load_runs (id, product_id, node_id, trigger_kind, started_at, duration_ms, row_count, byte_count, succeeded, error_code, cost_micros) " +
        "VALUES (@id, @productId, @nodeId, @trigger, @startedAt, @duration, @rows, @bytes, @succeeded, @error, @cost)";

    internal const string PurgeSql = "DELETE FROM data_product_load_runs WHERE started_at < @before";

    private const string SummaryColumns =
        "product_id, COUNT(*), SUM(CASE WHEN succeeded = @ok THEN 0 ELSE 1 END), MAX(started_at), SUM(duration_ms), SUM(COALESCE(cost_micros, 0))";
    private const string SummaryFrom = " FROM data_product_load_runs WHERE started_at >= @since";
    private const string SummaryProduct = " AND product_id = @productId";
    private const string SummaryGroup = " GROUP BY product_id ORDER BY product_id";
    private const string SummaryPgSql = "SELECT " + SummaryColumns + SummaryFrom + SummaryGroup + " LIMIT @limit";
    private const string SummarySqlServerSql = "SELECT TOP (@limit) " + SummaryColumns + SummaryFrom + SummaryGroup;
    private const string SummaryOneProductPgSql = "SELECT " + SummaryColumns + SummaryFrom + SummaryProduct + SummaryGroup + " LIMIT @limit";
    private const string SummaryOneProductSqlServerSql = "SELECT TOP (@limit) " + SummaryColumns + SummaryFrom + SummaryProduct + SummaryGroup;

    private const string Columns = "id, product_id, node_id, trigger_kind, started_at, duration_ms, row_count, byte_count, succeeded, error_code, cost_micros";
    private const string From = " FROM data_product_load_runs WHERE product_id = @productId ORDER BY started_at DESC, id";
    private const string ListPgSql = "SELECT " + Columns + From + " LIMIT @limit";
    private const string ListSqlServerSql = "SELECT TOP (@limit) " + Columns + From;

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    public async Task RecordAsync(ProductLoadRun run, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(run);
        if (string.IsNullOrWhiteSpace(run.NodeId) || run.NodeId.Length > 64 || string.IsNullOrWhiteSpace(run.TriggerKind) || run.TriggerKind.Length > 16
            || run.ErrorCode is { Length: > 64 } || run.DurationMs < 0)
        {
            throw new ArgumentException("A load run field is invalid.", nameof(run));
        }

        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, InsertSql);
        cmd.AddBound("@id", run.Id.ToString("D"));
        cmd.AddBound("@productId", run.ProductId.ToString("D"));
        cmd.AddBound("@nodeId", run.NodeId);
        cmd.AddBound("@trigger", run.TriggerKind);
        cmd.AddBoundTimestamp("@startedAt", run.StartedAt);
        cmd.AddBound("@duration", run.DurationMs, DbType.Int64);
        cmd.AddBound("@rows", run.RowCount, DbType.Int64);
        cmd.AddBound("@bytes", run.ByteCount, DbType.Int64);
        cmd.AddBound("@succeeded", run.Succeeded, DbType.Boolean);
        cmd.AddBound("@error", run.ErrorCode, DbType.String);
        cmd.AddBound("@cost", run.CostMicros, DbType.Int64);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<ProductLoadRun>> ListAsync(Guid productId, int limit, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, _dialect.SelectSql(ListPgSql, ListSqlServerSql));
        cmd.AddBound("@productId", productId.ToString("D"));
        cmd.AddBound("@limit", Math.Min(limit, 1000), DbType.Int32);
        var rows = new List<ProductLoadRun>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new ProductLoadRun(
                Guid.Parse(r.GetString(0)),
                Guid.Parse(r.GetString(1)),
                r.GetString(2),
                r.GetString(3),
                UtcTimestamp.Read(r, 4),
                Convert.ToInt64(r.GetValue(5), CultureInfo.InvariantCulture),
                r.IsDBNull(6) ? null : Convert.ToInt64(r.GetValue(6), CultureInfo.InvariantCulture),
                r.IsDBNull(7) ? null : Convert.ToInt64(r.GetValue(7), CultureInfo.InvariantCulture),
                Convert.ToBoolean(r.GetValue(8), CultureInfo.InvariantCulture),
                r.IsDBNull(9) ? null : r.GetString(9),
                r.IsDBNull(10) ? null : Convert.ToInt64(r.GetValue(10), CultureInfo.InvariantCulture)));
        }

        return rows;
    }

    public async Task<IReadOnlyList<ProductLoadSummary>> SummarizeAsync(DateTimeOffset since, Guid? productId, int limit, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        var sql = productId is null
            ? _dialect.SelectSql(SummaryPgSql, SummarySqlServerSql)
            : _dialect.SelectSql(SummaryOneProductPgSql, SummaryOneProductSqlServerSql);
        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        cmd.AddBound("@ok", true, DbType.Boolean);
        cmd.AddBoundTimestamp("@since", since);
        if (productId is { } id)
        {
            cmd.AddBound("@productId", id.ToString("D"));
        }

        cmd.AddBound("@limit", Math.Min(limit, 1000), DbType.Int32);
        var rows = new List<ProductLoadSummary>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new ProductLoadSummary(
                Guid.Parse(r.GetString(0)),
                Convert.ToInt64(r.GetValue(1), CultureInfo.InvariantCulture),
                Convert.ToInt64(r.GetValue(2), CultureInfo.InvariantCulture),
                UtcTimestamp.Read(r, 3),
                Convert.ToInt64(r.GetValue(4), CultureInfo.InvariantCulture),
                Convert.ToInt64(r.GetValue(5), CultureInfo.InvariantCulture)));
        }

        return rows;
    }

    public async Task<int> PurgeAsync(DateTimeOffset olderThan, CancellationToken ct = default)
    {
        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, PurgeSql);
        cmd.AddBoundTimestamp("@before", olderThan);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}

/// <summary>Durable refresh requests of data products (<c>data_product_refresh_requests</c>): one row per product, merged by update.</summary>
public sealed class ProductRefreshQueueStore(IGovernanceSqlDialect dialect) : IProductRefreshQueue
{
    internal const string UpdateSql =
        "UPDATE data_product_refresh_requests SET reason = @reason, requested_by = @requestedBy, requested_at = @requestedAt, not_before = @notBefore WHERE product_id = @productId";

    internal const string InsertSql =
        "INSERT INTO data_product_refresh_requests (product_id, reason, requested_by, requested_at, not_before) VALUES (@productId, @reason, @requestedBy, @requestedAt, @notBefore)";

    internal const string ProductExistsSql = "SELECT 1 FROM data_products WHERE id = @productId";
    internal const string CompleteSql = "DELETE FROM data_product_refresh_requests WHERE product_id = @productId AND requested_at = @requestedAt";

    private const string Columns = "product_id, reason, requested_by, requested_at, not_before";
    private const string DueFrom = " FROM data_product_refresh_requests WHERE not_before IS NULL OR not_before <= @now ORDER BY requested_at, product_id";
    private const string DuePgSql = "SELECT " + Columns + DueFrom + " LIMIT @limit";
    private const string DueSqlServerSql = "SELECT TOP (@limit) " + Columns + DueFrom;

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    public async Task<bool> RequestAsync(ProductRefreshRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.RequestedBy);
        if (request.RequestedBy.Length > 256 || request.Reason is { Length: > 256 })
        {
            throw new ArgumentException("A refresh request field is too long.", nameof(request));
        }

        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using (var exists = conn.CreateGovernanceCommand(null, ProductExistsSql))
        {
            exists.AddBound("@productId", request.ProductId.ToString("D"));
            if (await exists.ExecuteScalarAsync(ct).ConfigureAwait(false) is null)
            {
                return false;
            }
        }

        // Two attempts: the update merges into a pending request, the insert creates the first one. A concurrent first request makes the insert
        // fail on the key; the second attempt then merges into it.
        for (var attempt = 0; attempt < 2; attempt++)
        {
            if (await WriteAsync(conn, UpdateSql, request, ct).ConfigureAwait(false) == 1)
            {
                return true;
            }

            try
            {
                if (await WriteAsync(conn, InsertSql, request, ct).ConfigureAwait(false) == 1)
                {
                    return true;
                }
            }
            catch (DbException ex) when (_dialect.IsUniqueViolation(ex))
            {
                // merged below
            }
        }

        throw new InvalidOperationException("The refresh request could not be recorded.");
    }

    public async Task<IReadOnlyList<ProductRefreshRequest>> ListDueAsync(DateTimeOffset now, int limit, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, _dialect.SelectSql(DuePgSql, DueSqlServerSql));
        cmd.AddBoundTimestamp("@now", now);
        cmd.AddBound("@limit", Math.Min(limit, 500), DbType.Int32);
        var rows = new List<ProductRefreshRequest>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new ProductRefreshRequest(Guid.Parse(r.GetString(0)), r.IsDBNull(1) ? null : r.GetString(1), r.GetString(2), UtcTimestamp.Read(r, 3), UtcTimestamp.ReadNullable(r, 4)));
        }

        return rows;
    }

    public async Task<bool> TryCompleteAsync(Guid productId, DateTimeOffset requestedAt, CancellationToken ct = default)
    {
        await using var conn = await ProductStoreConnections.OpenAsync(_dialect, ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, CompleteSql);
        cmd.AddBound("@productId", productId.ToString("D"));
        cmd.AddBoundTimestamp("@requestedAt", requestedAt);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    private static async Task<int> WriteAsync(DbConnection conn, string sql, ProductRefreshRequest request, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        cmd.AddBound("@productId", request.ProductId.ToString("D"));
        cmd.AddBound("@reason", request.Reason, DbType.String);
        cmd.AddBound("@requestedBy", request.RequestedBy);
        cmd.AddBoundTimestamp("@requestedAt", request.RequestedAt);
        cmd.AddBoundTimestamp("@notBefore", request.NotBefore);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}

internal static class ProductStoreConnections
{
    public static async Task<DbConnection> OpenAsync(IGovernanceSqlDialect dialect, CancellationToken ct)
    {
        var conn = dialect.CreateConnection();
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
