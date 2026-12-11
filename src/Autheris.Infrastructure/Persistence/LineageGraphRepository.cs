using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Lineage;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// PostgreSQL and SQL Server persistence of the lineage graph (<c>lineage_nodes</c>, <c>lineage_graph_state</c>, issue #1774). A tenant
/// group is keyed by the lower-cased tenant id (<see cref="LineageTenantGroup"/>; the empty key holds untenanted nodes). A replace writes
/// one group in one transaction: it advances the group's version row first (which serialises concurrent replaces of the same group), then
/// deletes the group's nodes and inserts the new ones. Every node is validated before anything is written, so an oversized or foreign
/// node rejects the whole replace and the persisted graph stays as it was.
/// </summary>
public sealed class LineageGraphRepository(GovernanceRepository repository, IGovernanceSqlDialect dialect, TimeProvider? timeProvider = null) : ILineageGraphRepository
{
    internal const int MaxTenantLength = 128;
    internal const int MaxNodeIdLength = 512;
    internal const int MaxNameLength = 512;
    internal const int MaxOwnerTeamLength = 256;
    internal const int MaxOwnerEmailLength = 320;

    /// <summary>Rows per INSERT; 9 parameters each keeps a statement far below the SQL Server limit of 2100 parameters.</summary>
    private const int InsertChunk = 100;

    private const string SelectSql =
        "SELECT tenant_key, node_id, name, node_type, downstream_ids_json, owner_team, owner_email, tenant_id FROM LINEAGE_NODES ORDER BY tenant_key, node_id";

    // Version rows are never deleted and only grow, so the sum grows with every replace of any group.
    private const string VersionSql = "SELECT COALESCE(SUM(version), 0) FROM LINEAGE_GRAPH_STATE";

    private const string PgAdvanceVersionSql =
        "INSERT INTO lineage_graph_state (tenant_key, version, updated_at) VALUES (@key, 1, @now) " +
        "ON CONFLICT (tenant_key) DO UPDATE SET version = lineage_graph_state.version + 1, updated_at = EXCLUDED.updated_at";

    private const string SqlServerAdvanceVersionSql =
        "IF EXISTS (SELECT 1 FROM dbo.LINEAGE_GRAPH_STATE WITH (UPDLOCK, HOLDLOCK) WHERE tenant_key = @key) " +
        "UPDATE dbo.LINEAGE_GRAPH_STATE SET version = version + 1, updated_at = @now WHERE tenant_key = @key " +
        "ELSE INSERT INTO dbo.LINEAGE_GRAPH_STATE (tenant_key, version, updated_at) VALUES (@key, 1, @now);";

    private readonly GovernanceRepository _repository = repository ?? throw new ArgumentNullException(nameof(repository));
    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    private bool IsSqlServer => _dialect is SqlServerGovernanceDialect;

    public async Task<IReadOnlyList<LineageNode>> LoadAllAsync(CancellationToken ct = default)
    {
        await using var conn = await _repository.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = SelectSql;
        var nodes = new List<LineageNode>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var key = reader.GetString(0);
            var tenantId = reader.IsDBNull(7) ? null : reader.GetString(7);
            // A row whose key does not match its own tenant id would join another tenant's group in memory: fail closed.
            if (!string.Equals(KeyOf(tenantId), key, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("A persisted lineage node is stored under another tenant group than its tenant (fail closed).");
            }

            nodes.Add(new LineageNode(
                reader.GetString(1),
                reader.GetString(2),
                FromStored(reader.GetString(3)),
                ParseDownstream(reader.GetString(4)),
                reader.IsDBNull(5) ? null : reader.GetString(5),
                reader.IsDBNull(6) ? null : reader.GetString(6),
                tenantId));
        }

        return nodes;
    }

    public async Task<long> GetGraphVersionAsync(CancellationToken ct = default)
    {
        await using var conn = await _repository.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = VersionSql;
        var value = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return value is null or DBNull ? 0L : Convert.ToInt64(value, CultureInfo.InvariantCulture);
    }

    public async Task ReplaceTenantGraphAsync(string? tenantId, IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        var key = KeyOf(tenantId);
        Validate(key, nodes);
        var now = _time.GetUtcNow();

        await using var conn = await _repository.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            await using (var version = Command(conn, tx, IsSqlServer ? SqlServerAdvanceVersionSql : PgAdvanceVersionSql))
            {
                version.AddBound("@key", key);
                version.AddBound("@now", now, DbType.DateTimeOffset);
                await version.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await using (var delete = Command(conn, tx, "DELETE FROM LINEAGE_NODES WHERE tenant_key = @key"))
            {
                delete.AddBound("@key", key);
                await delete.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            foreach (var chunk in nodes.Chunk(InsertChunk))
            {
                await InsertAsync(conn, tx, key, chunk, now, ct).ConfigureAwait(false);
            }

            await _repository.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
        }
        catch
        {
            await _repository.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>The stored group key: the lower-cased tenant id, or the empty string for untenanted nodes.</summary>
    internal static string KeyOf(string? tenantId) => LineageTenantGroup.Of(tenantId) ?? string.Empty;

    internal static string ToStored(LineageNodeType type) => type switch
    {
        LineageNodeType.Table => "TABLE",
        LineageNodeType.Column => "COLUMN",
        LineageNodeType.Dashboard => "DASHBOARD",
        LineageNodeType.Pipeline => "PIPELINE",
        LineageNodeType.ExternalService => "EXTERNAL_SERVICE",
        _ => throw new ArgumentOutOfRangeException(nameof(type), type, "Unknown lineage node type (fail closed).")
    };

    internal static LineageNodeType FromStored(string value) => value switch
    {
        "TABLE" => LineageNodeType.Table,
        "COLUMN" => LineageNodeType.Column,
        "DASHBOARD" => LineageNodeType.Dashboard,
        "PIPELINE" => LineageNodeType.Pipeline,
        "EXTERNAL_SERVICE" => LineageNodeType.ExternalService,
        _ => throw new InvalidOperationException("A persisted lineage node has an unknown node type (fail closed).")
    };

    /// <summary>Rejects the whole replace before any write when a node belongs to another tenant group or exceeds a column bound.</summary>
    internal static void Validate(string key, IReadOnlyCollection<LineageNode> nodes)
    {
        if (key.Length > MaxTenantLength)
        {
            throw new ArgumentException($"The lineage tenant exceeds {MaxTenantLength} characters.", nameof(key));
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var node in nodes)
        {
            ArgumentNullException.ThrowIfNull(node, nameof(nodes));
            if (!string.Equals(KeyOf(node.TenantId), key, StringComparison.Ordinal))
            {
                throw new ArgumentException("Every lineage node of a replace must belong to its tenant group.", nameof(nodes));
            }

            Bound(node.Id, MaxNodeIdLength, "id", required: true);
            Bound(node.Name, MaxNameLength, "name", required: true);
            Bound(node.OwnerTeam, MaxOwnerTeamLength, "owner team", required: false);
            Bound(node.OwnerEmail, MaxOwnerEmailLength, "owner email", required: false);
            Bound(node.TenantId, MaxTenantLength, "tenant", required: false);
            _ = ToStored(node.Type);
            if (!ids.Add(node.Id))
            {
                throw new ArgumentException("A lineage node id occurs twice in one tenant group.", nameof(nodes));
            }
        }
    }

    private static void Bound(string? value, int max, string what, bool required)
    {
        if (required && string.IsNullOrEmpty(value))
        {
            throw new ArgumentException($"A lineage node {what} is required.", nameof(value));
        }

        if (value is not null && value.Length > max)
        {
            throw new ArgumentException($"A lineage node {what} exceeds {max.ToString(CultureInfo.InvariantCulture)} characters.", nameof(value));
        }
    }

    private static async Task InsertAsync(DbConnection conn, DbTransaction tx, string key, LineageNode[] chunk, DateTimeOffset now, CancellationToken ct)
    {
        var sql = new StringBuilder(
            "INSERT INTO LINEAGE_NODES (tenant_key, node_id, name, node_type, downstream_ids_json, owner_team, owner_email, tenant_id, updated_at) VALUES ");
        await using var cmd = Command(conn, tx, string.Empty);
        cmd.AddBound("@key", key);
        cmd.AddBound("@now", now, DbType.DateTimeOffset);
        for (var i = 0; i < chunk.Length; i++)
        {
            var n = chunk[i];
            var p = "@p" + i.ToString(CultureInfo.InvariantCulture);
            sql.Append(i == 0 ? "(" : ", (")
                .Append("@key, ").Append(p).Append("id, ").Append(p).Append("name, ").Append(p).Append("type, ").Append(p).Append("down, ")
                .Append(p).Append("team, ").Append(p).Append("email, ").Append(p).Append("tid, @now)");
            cmd.AddBound(p + "id", n.Id);
            cmd.AddBound(p + "name", n.Name);
            cmd.AddBound(p + "type", ToStored(n.Type));
            cmd.AddBound(p + "down", JsonSerializer.Serialize(n.DownstreamNodeIds ?? []));
            cmd.AddBound(p + "team", n.OwnerTeam);
            cmd.AddBound(p + "email", n.OwnerEmail);
            cmd.AddBound(p + "tid", n.TenantId);
        }

        cmd.CommandText = sql.ToString();
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static string[] ParseDownstream(string json)
    {
        var ids = JsonSerializer.Deserialize<string[]>(json)
            ?? throw new InvalidOperationException("A persisted lineage node has no downstream list (fail closed).");
        return ids.Any(id => id is null)
            ? throw new InvalidOperationException("A persisted lineage node has a null downstream id (fail closed).")
            : ids;
    }

    private static DbCommand Command(DbConnection conn, DbTransaction tx, string sql)
    {
        var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        return cmd;
    }
}
