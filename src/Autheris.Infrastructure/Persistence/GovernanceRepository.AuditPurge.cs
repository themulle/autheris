namespace Autheris.Infrastructure.Persistence;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Audit;

public partial class GovernanceRepository
{
    public async Task<AuditPurgeCheckpoint?> GetLatestPurgeCheckpointAsync(CancellationToken ct = default)
    {
        await FlushAuditChannelAsync(ct).ConfigureAwait(false);
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        var sql = IsPostgreSql ? AuditSql.SelectLatestPurgeCheckpointPg : AuditSql.SelectLatestPurgeCheckpointSs;
        return await AuditSqlCore.GetLatestPurgeCheckpointAsync(conn, sql, ct).ConfigureAwait(false);
    }

    public async Task SavePurgeCheckpointAsync(AuditPurgeCheckpoint checkpoint, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        await FlushAuditChannelAsync(ct).ConfigureAwait(false);
        _auditAnchorStore?.SavePurgeCheckpoint(checkpoint);

        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        var sql = IsPostgreSql ? AuditSql.InsertPurgeCheckpointPg : AuditSql.InsertPurgeCheckpointSs;
        await AuditSqlCore.SavePurgeCheckpointAsync(conn, sql, checkpoint, ct).ConfigureAwait(false);
    }

    public async Task<(long MaxEligibleSequence, long FirstSurvivingSequence, string SurvivingPrevHash, long PurgeCount)?> PlanPurgePrefixAsync(
        DateTimeOffset thresholdUtc,
        CancellationToken ct = default)
    {
        await FlushAuditChannelAsync(ct).ConfigureAwait(false);
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        var plan = IsPostgreSql ? AuditSql.PurgePlanPg : AuditSql.PurgePlanSs;
        return await AuditSqlCore.PlanPurgePrefixAsync(conn, plan, thresholdUtc, ct).ConfigureAwait(false);
    }

    public async Task<int> ExecutePurgeBatchAsync(long maxSequenceInclusive, int batchSize, CancellationToken ct = default)
    {
        await FlushAuditChannelAsync(ct).ConfigureAwait(false);
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        return await AuditSqlCore.ExecutePurgeBatchAsync(conn, _dialect, maxSequenceInclusive, batchSize, ct).ConfigureAwait(false);
    }
}
