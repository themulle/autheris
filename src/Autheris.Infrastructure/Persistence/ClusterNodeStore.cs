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
/// Heartbeat rows of the gateway replicas (<c>cluster_nodes</c>, governance step 0006). Every instant comes from the database clock
/// (the dialect <see cref="IGovernanceSqlDialect.UtcNow"/>, read once per heartbeat and bound to the statements), so node clocks never take
/// part in the liveness decision. The statements are the same on both engines. The own row is updated, or inserted on the first
/// heartbeat (only this process writes it, so the two steps cannot race); the start time of the first heartbeat is kept. Rows of
/// replicas gone for <see cref="PruneAfterSeconds"/> are removed.
/// </summary>
public sealed class ClusterNodeStore(IGovernanceSqlDialect dialect) : IClusterNodeRegistry
{
    /// <summary>Rows not refreshed for this long are deleted on the next heartbeat of any replica.</summary>
    internal const int PruneAfterSeconds = 600;

    internal const string UpdateSql =
        "UPDATE cluster_nodes SET last_seen_at = @now, node_name = @nodeName, shared_state = @sharedState WHERE node_id = @nodeId";

    internal const string InsertSql =
        "INSERT INTO cluster_nodes (node_id, node_name, started_at, last_seen_at, shared_state) VALUES (@nodeId, @nodeName, @now, @now, @sharedState)";

    internal const string PruneSql = "DELETE FROM cluster_nodes WHERE last_seen_at < @pruneBefore";

    internal const string LiveSql =
        "SELECT node_id, node_name, started_at, last_seen_at, shared_state FROM cluster_nodes WHERE node_id = @nodeId OR last_seen_at >= @liveSince";

    internal const string DeleteSql = "DELETE FROM cluster_nodes WHERE node_id = @nodeId";

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    public async Task<ClusterMembership> HeartbeatAsync(ClusterNodeIdentity self, TimeSpan liveness, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(self);
        await using var conn = _dialect.CreateConnection();
        await conn.OpenGovernanceAsync(ct).ConfigureAwait(false);

        DateTimeOffset now;
        await using (var clock = conn.CreateGovernanceCommand(null, SelectUtcNowSql()))
        {
            now = UtcTimestamp.FromScalar(await clock.ExecuteScalarAsync(ct).ConfigureAwait(false))
                ?? throw new InvalidOperationException("The governance database returned no current time.");
        }

        int updated;
        await using (var update = conn.CreateGovernanceCommand(null, UpdateSql))
        {
            BindIdentity(update, self, now);
            updated = await update.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        if (updated == 0)
        {
            await using var insert = conn.CreateGovernanceCommand(null, InsertSql);
            BindIdentity(insert, self, now);
            await insert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using (var prune = conn.CreateGovernanceCommand(null, PruneSql))
        {
            prune.AddBoundTimestamp("@pruneBefore", now - TimeSpan.FromSeconds(PruneAfterSeconds));
            await prune.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        ClusterNodeHeartbeat? own = null;
        var peers = new List<ClusterNodeHeartbeat>();
        await using (var read = conn.CreateGovernanceCommand(null, LiveSql))
        {
            read.AddBound("@nodeId", self.NodeId, DbType.String);
            read.AddBoundTimestamp("@liveSince", now - liveness);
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
        await using var cmd = conn.CreateGovernanceCommand(null, DeleteSql);
        cmd.AddBound("@nodeId", nodeId, DbType.String);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Reads the database clock: the dialect's UTC-now fragment is a constant of the engine, never caller input.</summary>
    private string SelectUtcNowSql() => "SELECT " + _dialect.UtcNow;

    private static void BindIdentity(DbCommand command, ClusterNodeIdentity self, DateTimeOffset now)
    {
        command.AddBound("@nodeId", self.NodeId, DbType.String);
        command.AddBound("@nodeName", self.NodeName, DbType.String);
        command.AddBoundTimestamp("@now", now);
        command.AddBound("@sharedState", self.SharedState, DbType.Boolean);
    }
}
