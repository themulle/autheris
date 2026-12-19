namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Standalone consent event outbox implementing <see cref="IConsentEventOutbox"/> over <see cref="IGovernanceDbSession"/> (#1856).
/// </summary>
public sealed class GovernanceConsentEventOutbox(IGovernanceDbSession session) : IConsentEventOutbox
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<long> AppendAsync(
        ConsentEventWrite entry,
        DbTransaction? transaction = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        if (transaction is not null)
        {
            var txConn = transaction.Connection ?? throw new InvalidOperationException("Transaction has no active connection.");
            return await AppendConsentEventInTransactionAsync(txConn, transaction, entry, _session.Dialect, ct).ConfigureAwait(false);
        }

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var seq = await AppendConsentEventInTransactionAsync(conn, tx, entry, _session.Dialect, ct).ConfigureAwait(false);
            await _session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return seq;
        }
        catch
        {
            await _session.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    internal static async Task<long> AppendConsentEventInTransactionAsync(
        DbConnection conn,
        DbTransaction tx,
        ConsentEventWrite entry,
        IGovernanceSqlDialect dialect,
        CancellationToken ct)
    {
        await AcquireConsentEventSeqLockAsync(conn, tx, dialect, ct).ConfigureAwait(false);

        // The sequence comes from the head row, never from MAX(seq): the retention purge may delete every event, and the head keeps the
        // sequence monotonic across it. The lock above serialises the advance.
        long nextSeq;
        await using (var seqCmd = conn.CreateGovernanceCommand(tx, dialect.SelectSql(PgAdvanceConsentEventHeadSql, SqlServerAdvanceConsentEventHeadSql)))
        {
            seqCmd.AddBound("@now", entry.CreatedAt.ToUniversalTime(), DbType.DateTimeOffset);
            var rawSeq = await seqCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            nextSeq = Convert.ToInt64(rawSeq, CultureInfo.InvariantCulture);
        }

        await using (var insertCmd = conn.CreateGovernanceCommand(tx, InsertConsentEventSql))
        {
            insertCmd.AddBound("@seq", nextSeq, DbType.Int64);
            insertCmd.AddBound("@id", entry.EventId.ToString("D"));
            insertCmd.AddBound("@type", entry.EventType);
            insertCmd.AddBound("@subjectId", entry.SubjectId);
            insertCmd.AddBound("@payload", entry.PayloadJson);
            insertCmd.AddBound("@createdAt", entry.CreatedAt.ToUniversalTime(), DbType.DateTimeOffset);
            await insertCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        if (entry.ExternalSystemId is { } externalSystemId)
        {
            await using var deliveryCmd = conn.CreateGovernanceCommand(tx, dialect.SelectSql(PgInsertWorkflowDeliverySql, SsInsertWorkflowDeliverySql));
            deliveryCmd.AddBound("@eventId", entry.EventId.ToString("D"));
            deliveryCmd.AddBound("@externalSystemId", externalSystemId.ToString("D"));
            deliveryCmd.AddBound("@nextAttemptAt", entry.CreatedAt.ToUniversalTime(), DbType.DateTimeOffset);
            await deliveryCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        // Issue #1161: every enabled observer gets a delivery, whatever the workflow mode and
        // whether the event is routed to a workflow system, in the same transaction as the event row.
        await using (var observerCmd = conn.CreateGovernanceCommand(tx, dialect.SelectSql(PgInsertObserverDeliverySql, SsInsertObserverDeliverySql)))
        {
            observerCmd.AddBound("@eventId", entry.EventId.ToString("D"));
            observerCmd.AddBound("@nextAttemptAt", entry.CreatedAt.ToUniversalTime(), DbType.DateTimeOffset);
            await observerCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        return nextSeq;
    }

    private const string InsertConsentEventSql = @"INSERT INTO CONSENT_EVENTS (seq, id, type, subject_id, payload_json, created_at)
VALUES (@seq, @id, @type, @subjectId, @payload, @createdAt)";

    private const string PgInsertWorkflowDeliverySql = @"INSERT INTO CONSENT_EVENT_DELIVERIES (event_id, external_system_id, attempts, next_attempt_at)
SELECT @eventId, s.id, 0, @nextAttemptAt
FROM EXTERNAL_WORKFLOW_SYSTEMS s
WHERE s.id = @externalSystemId AND s.enabled = TRUE AND s.system_role = 'WORKFLOW'
ON CONFLICT (event_id, external_system_id) DO NOTHING";

    private const string SsInsertWorkflowDeliverySql = @"INSERT INTO CONSENT_EVENT_DELIVERIES (event_id, external_system_id, attempts, next_attempt_at)
SELECT @eventId, s.id, 0, @nextAttemptAt
FROM EXTERNAL_WORKFLOW_SYSTEMS s
WHERE s.id = @externalSystemId AND s.enabled = 1 AND s.system_role = 'WORKFLOW'
  AND NOT EXISTS (SELECT 1 FROM CONSENT_EVENT_DELIVERIES d WHERE d.event_id = @eventId AND d.external_system_id = s.id)";

    private const string PgInsertObserverDeliverySql = @"INSERT INTO CONSENT_EVENT_DELIVERIES (event_id, external_system_id, attempts, next_attempt_at)
SELECT @eventId, s.id, 0, @nextAttemptAt
FROM EXTERNAL_WORKFLOW_SYSTEMS s
WHERE s.enabled = TRUE AND s.system_role = 'OBSERVER'
ON CONFLICT (event_id, external_system_id) DO NOTHING";

    private const string SsInsertObserverDeliverySql = @"INSERT INTO CONSENT_EVENT_DELIVERIES (event_id, external_system_id, attempts, next_attempt_at)
SELECT @eventId, s.id, 0, @nextAttemptAt
FROM EXTERNAL_WORKFLOW_SYSTEMS s
WHERE s.enabled = 1 AND s.system_role = 'OBSERVER'
  AND NOT EXISTS (SELECT 1 FROM CONSENT_EVENT_DELIVERIES d WHERE d.event_id = @eventId AND d.external_system_id = s.id)";

    private const string PgAdvanceConsentEventHeadSql = @"INSERT INTO CONSENT_EVENT_HEADS (id, last_seq, updated_at) VALUES (1, 1, @now)
ON CONFLICT (id) DO UPDATE SET last_seq = CONSENT_EVENT_HEADS.last_seq + 1, updated_at = EXCLUDED.updated_at
RETURNING last_seq";

    private const string SqlServerAdvanceConsentEventHeadSql = @"DECLARE @advanced TABLE (last_seq BIGINT NOT NULL);
UPDATE dbo.CONSENT_EVENT_HEADS SET last_seq = last_seq + 1, updated_at = @now OUTPUT inserted.last_seq INTO @advanced WHERE id = 1;
IF NOT EXISTS (SELECT 1 FROM @advanced)
    INSERT INTO dbo.CONSENT_EVENT_HEADS (id, last_seq, updated_at) OUTPUT inserted.last_seq INTO @advanced VALUES (1, 1, @now);
SELECT last_seq FROM @advanced";

    private static Task AcquireConsentEventSeqLockAsync(
        DbConnection conn,
        DbTransaction tx,
        IGovernanceSqlDialect dialect,
        CancellationToken ct) =>
        AcquireTenantSequenceLockAsync(conn, tx, "consent-events", dialect.Select(true, false), ct);

    /// <summary>
    /// Serialises the sequence allocation of a feed table (head row or <c>MAX(seq) + 1</c>) for the rest of the transaction: a
    /// PostgreSQL transaction-scoped advisory lock or a SQL Server transaction-owned app lock on <paramref name="lockKey"/>.
    /// </summary>
    internal static async Task AcquireTenantSequenceLockAsync(
        DbConnection conn,
        DbTransaction tx,
        string lockKey,
        bool isPg,
        CancellationToken ct)
    {
        var sql = isPg
            ? "SELECT pg_advisory_xact_lock(hashtext(@lockKey))"
            : "EXEC sp_getapplock @Resource = @lockKey, @LockMode = 'Exclusive', @LockOwner = 'Transaction'";
        await using var lockCmd = conn.CreateGovernanceCommand(tx, sql);
        lockCmd.AddBound("@lockKey", lockKey);
        if (isPg)
        {
            await lockCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        }
        else
        {
            await lockCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private const string PgClaimDeliveriesSql = @"
WITH picked AS (
    SELECT d.event_id, d.external_system_id
    FROM CONSENT_EVENT_DELIVERIES d
    WHERE d.delivered_at IS NULL
      AND d.dead_lettered_at IS NULL
      AND d.next_attempt_at <= @now
      AND (d.lease_until IS NULL OR d.lease_until <= @now)
      AND NOT EXISTS (
          SELECT 1
          FROM EXTERNAL_WORKFLOW_SYSTEMS s
          WHERE s.id = d.external_system_id
            AND s.system_role = 'OBSERVER'
            AND s.webhook_url = ''
      )
    ORDER BY d.next_attempt_at
    LIMIT @limit
    FOR UPDATE SKIP LOCKED
)
UPDATE CONSENT_EVENT_DELIVERIES d
SET lease_owner = @owner,
    lease_until = @leaseUntil,
    attempts = d.attempts + 1
FROM picked
JOIN CONSENT_EVENTS e ON e.id = picked.event_id
WHERE d.event_id = picked.event_id
  AND d.external_system_id = picked.external_system_id
RETURNING d.event_id, d.external_system_id, e.type, e.subject_id, e.payload_json, e.created_at, d.attempts, d.next_attempt_at;";

    private const string SsClaimDeliveriesSql = @"
WITH picked AS (
    SELECT TOP (@limit) d.*
    FROM dbo.CONSENT_EVENT_DELIVERIES d WITH (UPDLOCK, READPAST, ROWLOCK)
    WHERE d.delivered_at IS NULL
      AND d.dead_lettered_at IS NULL
      AND d.next_attempt_at <= @now
      AND (d.lease_until IS NULL OR d.lease_until <= @now)
      AND NOT EXISTS (
          SELECT 1
          FROM dbo.EXTERNAL_WORKFLOW_SYSTEMS s
          WHERE s.id = d.external_system_id
            AND s.system_role = 'OBSERVER'
            AND s.webhook_url = ''
      )
    ORDER BY d.next_attempt_at
)
UPDATE picked
SET lease_owner = @owner,
    lease_until = @leaseUntil,
    attempts = attempts + 1
OUTPUT inserted.event_id, inserted.external_system_id, e.type, e.subject_id, e.payload_json, e.created_at, inserted.attempts, inserted.next_attempt_at
FROM picked
JOIN dbo.CONSENT_EVENTS e ON e.id = picked.event_id;";

    public async Task<IReadOnlyList<PendingConsentEventDelivery>> ClaimDeliveriesAsync(
        int limit,
        DateTimeOffset now,
        TimeSpan leaseDuration,
        string leaseOwner,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(leaseOwner);
        var effectiveLimit = Math.Clamp(limit, 1, 500);
        var nowUtc = now.ToUniversalTime();
        var leaseUntil = (now + leaseDuration).ToUniversalTime();

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, _session.Dialect.SelectSql(PgClaimDeliveriesSql, SsClaimDeliveriesSql));
        cmd.AddBound("@limit", effectiveLimit, DbType.Int32);
        cmd.AddBound("@now", nowUtc, DbType.DateTimeOffset);
        cmd.AddBound("@leaseUntil", leaseUntil, DbType.DateTimeOffset);
        cmd.AddBound("@owner", leaseOwner);

        var items = new List<PendingConsentEventDelivery>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            items.Add(new PendingConsentEventDelivery(
                Guid.Parse(reader.GetString(0)),
                Guid.Parse(reader.GetString(1)),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                ConsentWorkflowSql.ReadOptionalTimestamp(reader, 5) ?? nowUtc,
                Convert.ToInt32(reader.GetValue(6), CultureInfo.InvariantCulture),
                ConsentWorkflowSql.ReadOptionalTimestamp(reader, 7) ?? nowUtc));
        }

        return items;
    }

    private const string MarkDeliveredSql = @"UPDATE CONSENT_EVENT_DELIVERIES
SET delivered_at = @deliveredAt, lease_until = NULL
WHERE event_id = @eventId AND external_system_id = @externalSystemId AND lease_owner = @owner";

    public async Task MarkDeliveredAsync(
        Guid eventId,
        Guid externalSystemId,
        string leaseOwner,
        DateTimeOffset deliveredAt,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(leaseOwner);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, MarkDeliveredSql);
        cmd.AddBound("@deliveredAt", deliveredAt.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@eventId", eventId.ToString("D"));
        cmd.AddBound("@externalSystemId", externalSystemId.ToString("D"));
        cmd.AddBound("@owner", leaseOwner);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private const string RescheduleDeliverySql = @"UPDATE CONSENT_EVENT_DELIVERIES
SET next_attempt_at = @nextAttemptAt, lease_owner = NULL, lease_until = NULL
WHERE event_id = @eventId AND external_system_id = @externalSystemId AND lease_owner = @owner";

    public async Task RescheduleDeliveryAsync(
        Guid eventId,
        Guid externalSystemId,
        string leaseOwner,
        DateTimeOffset nextAttemptAt,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(leaseOwner);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, RescheduleDeliverySql);
        cmd.AddBound("@nextAttemptAt", nextAttemptAt.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@eventId", eventId.ToString("D"));
        cmd.AddBound("@externalSystemId", externalSystemId.ToString("D"));
        cmd.AddBound("@owner", leaseOwner);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private const string MarkDeadLetteredSql = @"UPDATE CONSENT_EVENT_DELIVERIES
SET dead_lettered_at = @deadLetteredAt, lease_until = NULL
WHERE event_id = @eventId AND external_system_id = @externalSystemId AND lease_owner = @owner";

    public async Task MarkDeadLetteredAsync(
        Guid eventId,
        Guid externalSystemId,
        string leaseOwner,
        DateTimeOffset deadLetteredAt,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(leaseOwner);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, MarkDeadLetteredSql);
        cmd.AddBound("@deadLetteredAt", deadLetteredAt.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@eventId", eventId.ToString("D"));
        cmd.AddBound("@externalSystemId", externalSystemId.ToString("D"));
        cmd.AddBound("@owner", leaseOwner);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private const string PgReadFeedAllSql = @"SELECT e.seq, e.id, e.type, e.subject_id, e.payload_json, e.created_at
FROM CONSENT_EVENTS e
WHERE e.seq > @since
ORDER BY e.seq ASC
LIMIT @limit";

    private const string PgReadFeedSystemSql = @"SELECT e.seq, e.id, e.type, e.subject_id, e.payload_json, e.created_at
FROM CONSENT_EVENTS e
JOIN CONSENT_EVENT_DELIVERIES d ON d.event_id = e.id AND d.external_system_id = @externalSystemId
WHERE e.seq > @since
ORDER BY e.seq ASC
LIMIT @limit";

    private const string SsReadFeedAllSql = @"SELECT TOP (@limit) e.seq, e.id, e.type, e.subject_id, e.payload_json, e.created_at
FROM dbo.CONSENT_EVENTS e
WHERE e.seq > @since
ORDER BY e.seq ASC";

    private const string SsReadFeedSystemSql = @"SELECT TOP (@limit) e.seq, e.id, e.type, e.subject_id, e.payload_json, e.created_at
FROM dbo.CONSENT_EVENTS e
JOIN dbo.CONSENT_EVENT_DELIVERIES d ON d.event_id = e.id AND d.external_system_id = @externalSystemId
WHERE e.seq > @since
ORDER BY e.seq ASC";

    public async Task<ConsentEventFeedPage> ReadFeedAsync(
        long sinceSeq,
        int pageSize,
        Guid? externalSystemId = null,
        DateTimeOffset? retentionCutoff = null,
        CancellationToken ct = default)
    {
        var limit = Math.Clamp(pageSize, 1, 500);

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);

        if (sinceSeq > 0
            && await IsConsentEventCursorExpiredAsync(conn, sinceSeq, checkRetainedRange: retentionCutoff.HasValue, ct).ConfigureAwait(false))
        {
            return new ConsentEventFeedPage([], sinceSeq, CursorExpired: true);
        }

        var sql = externalSystemId.HasValue
            ? _session.Dialect.SelectSql(PgReadFeedSystemSql, SsReadFeedSystemSql)
            : _session.Dialect.SelectSql(PgReadFeedAllSql, SsReadFeedAllSql);
        await using var cmd = conn.CreateGovernanceCommand(null, sql);
        cmd.AddBound("@since", Math.Max(0L, sinceSeq), DbType.Int64);
        cmd.AddBound("@limit", limit, DbType.Int32);
        if (externalSystemId.HasValue)
        {
            cmd.AddBound("@externalSystemId", externalSystemId.Value.ToString("D"));
        }

        var events = new List<ConsentEventRecord>();
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                events.Add(new ConsentEventRecord(
                    Convert.ToInt64(reader.GetValue(0), CultureInfo.InvariantCulture),
                    Guid.Parse(reader.GetString(1)),
                    reader.GetString(2),
                    reader.GetString(3),
                    reader.GetString(4),
                    ConsentWorkflowSql.ReadOptionalTimestamp(reader, 5) ?? DateTimeOffset.UnixEpoch));
            }
        }

        // The expiry check runs again after the page: the oldest retained sequence only grows (the purge deletes from the bottom, appends go to
        // the top), so a purge that committed between the first check and the page read is seen here, and a page that a purge cut short is never
        // returned as current (no silent skip). A purge after the page makes the answer expired at worst, which is safe.
        if (sinceSeq > 0
            && await IsConsentEventCursorExpiredAsync(conn, sinceSeq, checkRetainedRange: retentionCutoff.HasValue, ct).ConfigureAwait(false))
        {
            return new ConsentEventFeedPage([], sinceSeq, CursorExpired: true);
        }

        var nextSince = events.Count > 0 ? events[^1].Seq : Math.Max(0L, sinceSeq);
        return new ConsentEventFeedPage(events, nextSince, CursorExpired: false);
    }

    private const string SelectConsentEventCursorRangeSql = @"SELECT (SELECT h.last_seq FROM CONSENT_EVENT_HEADS h WHERE h.id = 1),
       (SELECT MIN(e.seq) FROM CONSENT_EVENTS e)";

    /// <summary>
    /// A cursor is expired when it does not belong to the current sequence history: it is beyond the head
    /// (<c>consent_event_heads.last_seq</c>, 0 when there never was an event), or events after the cursor were purged (the log is
    /// empty or its oldest retained event is more than one past the cursor). The head is used for the per-system feed as
    /// well, because a system's own deliveries may be purged. Without retention nothing is purged, so the retained range is only
    /// checked when a retention cutoff is configured.
    /// </summary>
    private static async Task<bool> IsConsentEventCursorExpiredAsync(
        DbConnection conn,
        long sinceSeq,
        bool checkRetainedRange,
        CancellationToken ct)
    {
        await using var rangeCmd = conn.CreateGovernanceCommand(null, SelectConsentEventCursorRangeSql);
        await using var reader = await rangeCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return true;
        }

        var headSeq = reader.IsDBNull(0) ? 0L : Convert.ToInt64(reader.GetValue(0), CultureInfo.InvariantCulture);
        if (sinceSeq > headSeq)
        {
            return true;
        }

        if (!checkRetainedRange || sinceSeq >= headSeq)
        {
            return false;
        }

        return reader.IsDBNull(1) || sinceSeq + 1 < Convert.ToInt64(reader.GetValue(1), CultureInfo.InvariantCulture);
    }

    private const string PurgeExpiredDeliveriesSql = @"DELETE FROM CONSENT_EVENT_DELIVERIES
WHERE event_id IN (SELECT e.id FROM CONSENT_EVENTS e WHERE e.created_at < @cutoff)";

    private const string PurgeExpiredEventsSql = "DELETE FROM CONSENT_EVENTS WHERE created_at < @cutoff";

    public async Task<int> PurgeExpiredEventsAsync(DateTimeOffset olderThan, CancellationToken ct = default)
    {
        var cutoff = olderThan.ToUniversalTime();
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            // Every event older than the cutoff goes, including the newest: the sequence continues from CONSENT_EVENT_HEADS,
            // which the purge never touches.
            await using (var delDeliveries = conn.CreateGovernanceCommand(tx, PurgeExpiredDeliveriesSql))
            {
                delDeliveries.AddBound("@cutoff", cutoff, DbType.DateTimeOffset);
                await delDeliveries.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            int deleted;
            await using (var delEvents = conn.CreateGovernanceCommand(tx, PurgeExpiredEventsSql))
            {
                delEvents.AddBound("@cutoff", cutoff, DbType.DateTimeOffset);
                deleted = await delEvents.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await _session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return deleted;
        }
        catch
        {
            await _session.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }
}
