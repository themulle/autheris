namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.ConsentRequests.ProfileAssignments;
using Autheris.Application.Governance.Grants;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Standalone store implementing <see cref="IProfileAssignmentStore"/> over <see cref="IGovernanceDbSession"/> (#1856).
/// </summary>
public sealed class GovernanceProfileAssignmentStore(IGovernanceDbSession session) : IProfileAssignmentStore
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    private sealed class ProfileAssignmentDbTx(IGovernanceDbSession session, DbConnection conn, DbTransaction tx) : IProfileAssignmentTransaction
    {
        private bool _completed;
        public DbTransaction Transaction => tx;

        public async Task CommitAsync(CancellationToken ct = default)
        {
            await session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            _completed = true;
        }

        public async Task RollbackAsync(CancellationToken ct = default)
        {
            await session.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            _completed = true;
        }

        public async ValueTask DisposeAsync()
        {
            if (!_completed)
            {
                try { await tx.RollbackAsync().ConfigureAwait(false); } catch { }
                session.OnTransactionRolledBack(tx);
            }

            await tx.DisposeAsync().ConfigureAwait(false);
            await conn.DisposeAsync().ConfigureAwait(false);
        }
    }

    private const string PgUpsertProfileItemSql = @"
INSERT INTO PROFILE_ASSIGNMENT_ITEMS
    (request_id, item_no, object_ref, owner_sid, owner_decision, decided_by, decided_at)
VALUES
    (@requestId, @itemNo, @objectRef, @ownerSid, @decision, @decidedBy, @decidedAt)
ON CONFLICT (request_id, item_no, owner_sid) DO UPDATE SET
    object_ref = EXCLUDED.object_ref,
    owner_decision = EXCLUDED.owner_decision,
    decided_by = EXCLUDED.decided_by,
    decided_at = EXCLUDED.decided_at";

    private const string SsUpsertProfileItemSql = @"
MERGE dbo.PROFILE_ASSIGNMENT_ITEMS WITH (HOLDLOCK) AS target
USING (SELECT @requestId AS request_id, @itemNo AS item_no, @ownerSid AS owner_sid) AS src
   ON target.request_id = src.request_id
  AND target.item_no = src.item_no AND target.owner_sid = src.owner_sid
WHEN MATCHED THEN UPDATE SET
    object_ref = @objectRef,
    owner_decision = @decision,
    decided_by = @decidedBy,
    decided_at = @decidedAt
WHEN NOT MATCHED THEN
    INSERT (request_id, item_no, object_ref, owner_sid, owner_decision, decided_by, decided_at)
    VALUES (@requestId, @itemNo, @objectRef, @ownerSid, @decision, @decidedBy, @decidedAt);";

    private const string SelectProfileItemsSql = @"
SELECT request_id, item_no, object_ref, owner_sid, owner_decision, decided_by, decided_at
FROM PROFILE_ASSIGNMENT_ITEMS
WHERE request_id = @requestId
ORDER BY item_no ASC, owner_sid ASC";

    private const string DecideProfileItemsAllSql = @"
UPDATE PROFILE_ASSIGNMENT_ITEMS
SET owner_decision = @decision, decided_by = @decidedBy, decided_at = @decidedAt
WHERE request_id = @requestId AND owner_decision = 'PENDING'";

    private const string DecideProfileItemsByOwnerSql = @"
UPDATE PROFILE_ASSIGNMENT_ITEMS
SET owner_decision = @decision, decided_by = @decidedBy, decided_at = @decidedAt
WHERE request_id = @requestId AND owner_decision = 'PENDING' AND UPPER(owner_sid) = UPPER(@ownerSid)";

    private const string SelectActiveProfileConsentsSql = @"
SELECT c.id, c.table_id, c.consent_request_id, c.effect, c.grantee_type,
       c.grantee_sid, c.valid_from, c.valid_to,
       c.is_revoked, c.renewal_count,
       c.grant_source, c.grant_record_seq, c.profile_assignment_id, c.expiry_notice_stage,
       t.source_name, t.schema_name, t.table_name,
       c.object_pattern, c.data_source, c.column_set_mode, c.workflow_mode, c.profile_item_no,
       c.grant_kind, c.approver_capacity, c.self_grant, c.target_columns
FROM CONSENTS c
LEFT JOIN TABLES t ON c.table_id = t.id
WHERE c.profile_assignment_id = @assignmentId
  AND c.is_revoked = 0";

    private const string SelectMaxApprovalStepSql = "SELECT COALESCE(MAX(step_number), 0) + 1 FROM APPROVAL_STEPS WHERE consent_request_id = @id";

    public async Task<IProfileAssignmentTransaction> BeginTransactionAsync(CancellationToken ct = default)
    {
        var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        return new ProfileAssignmentDbTx(_session, conn, tx);
    }

    public async Task UpsertAssignmentItemsAsync(
        DbTransaction? transaction, IReadOnlyList<ProfileAssignmentItemRow> items, CancellationToken ct = default)
    {
        if (items.Count == 0)
        {
            return;
        }

        var ownedConn = transaction is null ? await _session.OpenConnectionAsync(ct).ConfigureAwait(false) : null;
        var conn = transaction?.Connection ?? ownedConn!;
        var sql = _session.Dialect.Select(PgUpsertProfileItemSql, SsUpsertProfileItemSql);
        try
        {
            foreach (var item in items)
            {
                await using var cmd = conn.CreateGovernanceCommand(transaction, sql);
                cmd.AddBound("@requestId", item.RequestId.ToString("D"));
                cmd.AddBound("@itemNo", item.ItemNo, DbType.Int32);
                cmd.AddBound("@objectRef", item.ObjectRef);
                cmd.AddBound("@ownerSid", item.OwnerSid);
                cmd.AddBound("@decision", item.OwnerDecision);
                cmd.AddBound("@decidedBy", (object?)item.DecidedBy ?? DBNull.Value);
                cmd.AddBound("@decidedAt", item.DecidedAt.HasValue ? item.DecidedAt.Value.ToUniversalTime() : DBNull.Value, DbType.DateTimeOffset);
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
        }
        finally
        {
            if (ownedConn is not null)
            {
                await ownedConn.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public async Task<IReadOnlyList<ProfileAssignmentItemRow>> GetAssignmentItemsAsync(
        DbTransaction? transaction, Guid requestId, CancellationToken ct = default)
    {
        var ownedConn = transaction is null ? await _session.OpenConnectionAsync(ct).ConfigureAwait(false) : null;
        var conn = transaction?.Connection ?? ownedConn!;
        try
        {
            await using var cmd = conn.CreateGovernanceCommand(transaction, SelectProfileItemsSql);
            cmd.AddBound("@requestId", requestId.ToString("D"));

            var list = new List<ProfileAssignmentItemRow>();
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                list.Add(new ProfileAssignmentItemRow(
                    Guid.Parse(reader.GetString(0)),
                    reader.GetInt32(1),
                    reader.GetString(2),
                    reader.GetString(3),
                    reader.GetString(4),
                    reader.IsDBNull(5) ? null : reader.GetString(5),
                    ConsentWorkflowSql.ReadOptionalTimestamp(reader, 6)));
            }

            return list;
        }
        finally
        {
            if (ownedConn is not null)
            {
                await ownedConn.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public async Task<int> DecideAssignmentItemsAsync(
        DbTransaction transaction, Guid requestId, IReadOnlyCollection<string> targetOwnerSids,
        string decision, string decidedBy, DateTimeOffset decidedAt, bool decideAllPending, CancellationToken ct = default)
    {
        var conn = transaction.Connection ?? throw new InvalidOperationException("Transaction connection unavailable.");
        if (decideAllPending)
        {
            await using var cmd = conn.CreateGovernanceCommand(transaction, DecideProfileItemsAllSql);
            cmd.AddBound("@decision", decision);
            cmd.AddBound("@decidedBy", decidedBy);
            cmd.AddBound("@decidedAt", decidedAt.ToUniversalTime(), DbType.DateTimeOffset);
            cmd.AddBound("@requestId", requestId.ToString("D"));
            return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        int updated = 0;
        foreach (var ownerSid in targetOwnerSids)
        {
            await using var cmd = conn.CreateGovernanceCommand(transaction, DecideProfileItemsByOwnerSql);
            cmd.AddBound("@decision", decision);
            cmd.AddBound("@decidedBy", decidedBy);
            cmd.AddBound("@decidedAt", decidedAt.ToUniversalTime(), DbType.DateTimeOffset);
            cmd.AddBound("@requestId", requestId.ToString("D"));
            cmd.AddBound("@ownerSid", ownerSid);
            updated += await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        return updated;
    }

    public async Task<IReadOnlyList<Consent>> GetConsentsByProfileAssignmentAsync(
        DbTransaction? transaction, Guid profileAssignmentId, CancellationToken ct = default)
    {
        var ownedConn = transaction is null ? await _session.OpenConnectionAsync(ct).ConfigureAwait(false) : null;
        var conn = transaction?.Connection ?? ownedConn!;
        try
        {
            await using var cmd = conn.CreateGovernanceCommand(transaction, SelectActiveProfileConsentsSql);
            cmd.AddBound("@assignmentId", profileAssignmentId.ToString("D"));

            var list = new List<Consent>();
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                list.Add(ReadConsentRowWithTable(reader, hasPatternCols: true));
            }

            if (list.Count > 0)
            {
                if (transaction is null)
                {
                    await HydrateAsync(conn, list, ct).ConfigureAwait(false);
                }
                else
                {
                    await using var readConn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
                    await HydrateAsync(readConn, list, ct).ConfigureAwait(false);
                }
            }

            return list;
        }
        finally
        {
            if (ownedConn is not null)
            {
                await ownedConn.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Rules, filters, write rules, row scopes and (#2011 M-1) the approving owners of pattern grants: revocation by a container owner
    /// is decided on <see cref="Consent.ApprovingOwners"/>.
    /// </summary>
    private static async Task HydrateAsync(DbConnection conn, List<Consent> consents, CancellationToken ct)
    {
        await ConsentSqlCore.HydrateConsentsBatchAsync(conn, consents, ct).ConfigureAwait(false);
        await GovernanceRepository.ConsentPatternSql.HydrateApprovingOwnersBatchAsync(conn, consents, ct).ConfigureAwait(false);
    }

    public Task<Consent?> GetConsentByIdInTransactionAsync(
        DbTransaction transaction, Guid consentId, CancellationToken ct = default) =>
        _session.GetConsentByIdAsync(consentId, ct);

    public async Task<bool> MarkConsentRevokedInTransactionAsync(
        DbTransaction transaction, Guid consentId, Sid actorSid, string reason, DateTimeOffset now, CancellationToken ct = default)
    {
        var conn = transaction.Connection ?? throw new InvalidOperationException("Transaction connection unavailable.");
        return await ConsentGrantSqlCore.MarkRevokedAsync(conn, transaction, consentId, actorSid, reason, now, ct).ConfigureAwait(false);
    }

    public async Task AppendGrantRevokedEventsInTransactionAsync(
        DbTransaction transaction, IReadOnlyList<RevokedProfileGrant> revokedGrants, DateTimeOffset occurredAt, CancellationToken ct = default)
    {
        if (revokedGrants.Count == 0)
        {
            return;
        }

        var conn = transaction.Connection ?? throw new InvalidOperationException("Transaction connection unavailable.");
        var pending = new List<PendingGrantRevokedEvent>(revokedGrants.Count);
        foreach (var grant in revokedGrants)
        {
            pending.Add(new PendingGrantRevokedEvent(grant.ConsentId, grant.Table, occurredAt));
        }

        await _session.EmitGrantRevokedEventsInTransactionAsync(conn, transaction, pending, ct, requireRoutingRow: true).ConfigureAwait(false);
    }

    public async Task AddApprovingOwnersInTransactionAsync(
        DbTransaction transaction, Consent consent, IReadOnlyCollection<string> ownerSids, CancellationToken ct = default)
    {
        consent.ApprovingOwners = [.. ownerSids];
        await GovernanceRepository.ConsentPatternSql.InsertApprovingOwnersAsync(transaction, consent, ct).ConfigureAwait(false);
    }

    // A pattern consent (no table) advances the catalog version instead of a table epoch, as its direct create and revoke do.
    // The domain governance epoch is bumped in the same transaction, so other replicas observe the grant from the database.
    public Task IncrementTableEpochInTransactionAsync(DbTransaction transaction, TableIdentifier table, CancellationToken ct = default) =>
        PolicyEpochStore.BumpDomainEpochAfterAsync(
            string.IsNullOrWhiteSpace(table.TableName)
                ? _session.BumpCatalogVersionAsync(transaction.Connection!, transaction, 0, 1, ct)
                : _session.IncrementTableEpochAsync(transaction.Connection!, transaction, table, ct),
            transaction,
            _session.Dialect is SqlServerGovernanceDialect,
            ct);

    public Task RecordAuditInTransactionAsync(
        DbTransaction transaction, AuditLogEntry entry, CancellationToken ct = default) =>
        _session.EnlistAuditEventAsync(entry, transaction, ct);

    public async Task ApplyRequestStepAndStatusInTransactionAsync(
        DbTransaction transaction, ConsentRequest req, string? newStatus, Sid approverSid,
        string stepDecision, string? reason, DateTimeOffset decidedAt, CancellationToken ct = default)
    {
        var conn = transaction.Connection ?? throw new InvalidOperationException("Transaction connection unavailable.");
        if (stepDecision == "APPROVED")
        {
            await using var maxCmd = conn.CreateGovernanceCommand(transaction, SelectMaxApprovalStepSql);
            maxCmd.AddBound("@id", req.Id.ToString());
            int stepNumber = Convert.ToInt32(await maxCmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
            await ConsentSqlCore.InsertApprovedStepAsync(conn, transaction, Guid.NewGuid(), req.Id, stepNumber, approverSid, decidedAt, ct).ConfigureAwait(false);
        }
        else
        {
            await ConsentSqlCore.InsertRejectedStepAsync(conn, transaction, req.Id, approverSid, reason ?? stepDecision, decidedAt, ct).ConfigureAwait(false);
        }

        if (!string.IsNullOrWhiteSpace(newStatus))
        {
            await ConsentSqlCore.ApplyGuardedStatusAsync(conn, transaction, null, req.Id, newStatus, req.Status, ct, decidedAt).ConfigureAwait(false);
        }
    }

    public async Task InvalidateTablesAfterCommitAsync(
        IReadOnlyCollection<TableIdentifier> tables, CancellationToken ct = default)
    {
        var specific = tables.Where(static t => !string.IsNullOrWhiteSpace(t.TableName)).ToArray();
        if (specific.Length < tables.Count)
            await _session.WriteInvalidator.InvalidateWideAsync(await _session.GetCatalogVersionAsync(ct).ConfigureAwait(false), invalidateAccessProfiles: true, ct: ct).ConfigureAwait(false);
        if (specific.Length > 0)
            await _session.WriteInvalidator.InvalidateTablesAsync(specific, metadataInvalidator: _session.InvalidateTableMetadata, ct: ct).ConfigureAwait(false);
    }

    private static Consent ReadConsentRowWithTable(DbDataReader reader, bool hasPatternCols)
    {
        var granteeSidStr = reader.IsDBNull(5) ? null : reader.GetString(5);
        var tableId = reader.IsDBNull(1) ? Guid.Empty : Guid.Parse(reader.GetString(1));
        var table = reader.IsDBNull(14)
            ? default
            : new TableIdentifier(reader.GetString(14), reader.GetString(15), reader.GetString(16));

        var kindOrdinal = hasPatternCols ? 22 : 17;
        return new Consent
        {
            Id = Guid.Parse(reader.GetString(0)),
            TableId = tableId,
            TableIdentifier = table,
            ConsentRequestId = ConsentWorkflowSql.ReadOptionalGuid(reader, 2),
            Effect = PersistedVocabularies.ConsentEffect.FromStored(reader.GetString(3)),
            GranteeType = PersistedVocabularies.GranteeType.FromStored(reader.GetString(4)),
            GranteeSid = !string.IsNullOrEmpty(granteeSidStr) ? new Sid(granteeSidStr) : (Sid?)null,
            ValidFrom = ConsentWorkflowSql.ReadOptionalTimestamp(reader, 6) ?? DateTimeOffset.MinValue,
            ValidTo = ConsentWorkflowSql.ReadOptionalTimestamp(reader, 7) ?? DateTimeOffset.MaxValue,
            IsRevoked = Convert.ToInt32(reader.GetValue(8), CultureInfo.InvariantCulture) == 1,
            RenewalCount = Convert.ToInt32(reader.GetValue(9), CultureInfo.InvariantCulture),
            GrantSource = ConsentWorkflowSql.ReadGrantSource(reader, 10),
            GrantRecordSeq = ConsentWorkflowSql.ReadInt64OrZero(reader, 11),
            ProfileAssignmentId = ConsentWorkflowSql.ReadOptionalGuid(reader, 12),
            ExpiryNoticeStage = (int)ConsentWorkflowSql.ReadInt64OrZero(reader, 13),
            ObjectPattern = hasPatternCols ? ConsentWorkflowSql.ReadOptionalString(reader, 17) : null,
            DataSource = hasPatternCols ? ConsentWorkflowSql.ReadOptionalString(reader, 18) : null,
            ColumnSetMode = hasPatternCols
                ? ColumnSetModeExtensions.ParseColumnSetModeOrDefault(ConsentWorkflowSql.ReadOptionalString(reader, 19))
                : ColumnSetMode.Explicit,
            WorkflowMode = hasPatternCols
                ? ConsentWorkflowSql.ReadWorkflowMode(reader, 20)
                : ConsentWorkflowMode.Internal,
            ProfileItemNo = hasPatternCols && reader.FieldCount > 21 && !reader.IsDBNull(21) ? reader.GetInt32(21) : null,
            GrantKind = ConsentWorkflowSql.ReadGrantKind(reader, kindOrdinal),
            ApproverCapacity = ConsentWorkflowSql.ReadApproverCapacity(reader, kindOrdinal + 1),
            SelfGrant = ConsentWorkflowSql.ReadBooleanOrFalse(reader, kindOrdinal + 2),
            TargetColumns = ConsentWorkflowSql.ReadTargetColumns(reader, kindOrdinal + 3)
        };
    }
}
