using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Cluster;
using Autheris.Infrastructure.Persistence.Dialects;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// Heartbeat rows of the gateway replicas (<c>cluster_nodes</c>, governance step 0006). Every instant is database time
/// (<c>CURRENT_TIMESTAMP</c> on PostgreSQL, <c>SYSDATETIMEOFFSET()</c> on SQL Server), so node clocks never take part in the liveness
/// decision. The upsert keeps the start time of the first heartbeat; rows of replicas gone for <see cref="PruneAfterSeconds"/> are removed.
/// </summary>
public sealed class ClusterNodeStore(IGovernanceSqlDialect dialect) : IClusterNodeRegistry
{
    /// <summary>Rows not refreshed for this long are deleted on the next heartbeat of any replica.</summary>
    internal const int PruneAfterSeconds = 600;

    internal const string UpsertPgSql =
        "INSERT INTO cluster_nodes (node_id, node_name, started_at, last_seen_at, shared_state) " +
        "VALUES (@nodeId, @nodeName, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, @sharedState) " +
        "ON CONFLICT (node_id) DO UPDATE SET last_seen_at = CURRENT_TIMESTAMP, node_name = EXCLUDED.node_name, shared_state = EXCLUDED.shared_state";

    internal const string UpsertSsSql =
        "MERGE cluster_nodes WITH (HOLDLOCK) AS target USING (VALUES (@nodeId)) AS source (node_id) ON target.node_id = source.node_id " +
        "WHEN MATCHED THEN UPDATE SET last_seen_at = SYSDATETIMEOFFSET(), node_name = @nodeName, shared_state = @sharedState " +
        "WHEN NOT MATCHED THEN INSERT (node_id, node_name, started_at, last_seen_at, shared_state) " +
        "VALUES (@nodeId, @nodeName, SYSDATETIMEOFFSET(), SYSDATETIMEOFFSET(), @sharedState);";

    internal const string PrunePgSql =
        "DELETE FROM cluster_nodes WHERE last_seen_at < CURRENT_TIMESTAMP - (@pruneSeconds * INTERVAL '1 second')";

    internal const string PruneSsSql =
        "DELETE FROM cluster_nodes WHERE last_seen_at < DATEADD(second, -@pruneSeconds, SYSDATETIMEOFFSET())";

    internal const string LivePgSql =
        "SELECT node_id, node_name, started_at, last_seen_at, shared_state FROM cluster_nodes " +
        "WHERE node_id = @nodeId OR last_seen_at >= CURRENT_TIMESTAMP - (@livenessSeconds * INTERVAL '1 second')";

    internal const string LiveSsSql =
        "SELECT node_id, node_name, started_at, last_seen_at, shared_state FROM cluster_nodes " +
        "WHERE node_id = @nodeId OR last_seen_at >= DATEADD(second, -@livenessSeconds, SYSDATETIMEOFFSET())";

    internal const string DeleteSql = "DELETE FROM cluster_nodes WHERE node_id = @nodeId";

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    private bool SqlServer => _dialect is not PostgreSqlGovernanceDialect;

    public async Task<ClusterMembership> HeartbeatAsync(ClusterNodeIdentity self, TimeSpan liveness, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(self);
        var livenessSeconds = (int)Math.Ceiling(liveness.TotalSeconds);
        await using var conn = _dialect.CreateConnection();
        await conn.OpenGovernanceAsync(ct).ConfigureAwait(false);

        await using (var upsert = conn.CreateCommand())
        {
            upsert.CommandText = SqlServer ? UpsertSsSql : UpsertPgSql;
            upsert.AddBound("@nodeId", self.NodeId, DbType.String);
            upsert.AddBound("@nodeName", self.NodeName, DbType.String);
            upsert.AddBound("@sharedState", self.SharedState, DbType.Boolean);
            await upsert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using (var prune = conn.CreateCommand())
        {
            prune.CommandText = SqlServer ? PruneSsSql : PrunePgSql;
            prune.AddBound("@pruneSeconds", PruneAfterSeconds, DbType.Int32);
            await prune.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        ClusterNodeHeartbeat? own = null;
        var peers = new List<ClusterNodeHeartbeat>();
        await using (var read = conn.CreateCommand())
        {
            read.CommandText = SqlServer ? LiveSsSql : LivePgSql;
            read.AddBound("@nodeId", self.NodeId, DbType.String);
            read.AddBound("@livenessSeconds", livenessSeconds, DbType.Int32);
            await using var reader = await read.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var row = new ClusterNodeHeartbeat(
                    reader.GetString(0),
                    reader.GetString(1),
                    UtcTimestamp.Read(reader, 2),
                    UtcTimestamp.Read(reader, 3),
                    Convert.ToBoolean(reader.GetValue(4), CultureInfo.InvariantCulture));
                if (string.Equals(row.NodeId, self.NodeId, StringComparison.Ordinal))
                {
                    own = row;
                }
                else
                {
                    peers.Add(row);
                }
            }
        }

        // The own row was written above in the same session; a missing row means the write did not land.
        return own is null
            ? throw new InvalidOperationException("The cluster heartbeat row was not written.")
            : new ClusterMembership(own, peers);
    }

    public async Task RemoveAsync(string nodeId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(nodeId);
        await using var conn = _dialect.CreateConnection();
        await conn.OpenGovernanceAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = DeleteSql;
        cmd.AddBound("@nodeId", nodeId, DbType.String);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
