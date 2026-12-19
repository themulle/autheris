namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Grants;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

public partial class GovernanceRepository : IGrantExpiryStore
{
    public async Task DeleteConsentRequestAsync(Guid requestId, CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            await ConsentSqlCore.DeleteConsentRequestRowsAsync(conn, tx, requestId, ct).ConfigureAwait(false);
            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    private async Task HydrateConsentsBatchAsync(DbConnection conn, List<Consent> consents, CancellationToken ct)
    {
        await ConsentSqlCore.HydrateConsentsBatchAsync(conn, consents, ct).ConfigureAwait(false);
        await ConsentPatternSql.HydrateApprovingOwnersBatchAsync(conn, consents, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Owner check of the repository-level request decisions: <paramref name="approverSid"/> must be exactly the owner group of the domain
    /// the table is explicitly assigned to. Group membership is not expanded here and the Unassigned domain never
    /// qualifies, so this is never broader than <c>IContainerOwnership</c> (fail closed).
    /// </summary>
    private async Task<bool> IsContainerOwnerGroupInternalAsync(TableIdentifier table, Sid approverSid, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(approverSid.Value))
        {
            return false;
        }

        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = ContainerOwnerGroupForTableSql;
        cmd.AddBound("@unassignedId", Guid.Empty.ToString("D"));
        cmd.AddBound("@domain", table.Domain);
        cmd.AddBound("@schema", table.Schema);
        cmd.AddBound("@table", table.TableName);
        cmd.AddBound("@apprSid", approverSid.Value.Trim());
        var count = Convert.ToInt64(await ExecuteScalarAsync(cmd, "ConsentSupport.CheckContainerOwnerGroup", ct).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture);
        return count > 0;
    }

    private const string ContainerOwnerGroupForTableSql = @"SELECT COUNT(*)
FROM TABLES t
INNER JOIN GOVERNANCE_DOMAIN_TABLES dt ON dt.table_id = t.id
INNER JOIN GOVERNANCE_DOMAINS d ON d.id = dt.domain_id
WHERE LOWER(t.source_name) = LOWER(@domain) AND LOWER(t.schema_name) = LOWER(@schema) AND LOWER(t.table_name) = LOWER(@table)
  AND t.is_active = 1
  AND d.id <> @unassignedId
  AND d.owner_group_sid IS NOT NULL
  AND UPPER(d.owner_group_sid) = UPPER(@apprSid)";

    public async Task<IReadOnlyList<ExpiringGrantCandidate>> GetGrantsWithPendingReminderAsync(
        DateTimeOffset now,
        DateTimeOffset horizon,
        int maxStage,
        GrantExpirySweepCursor? after = null,
        int limit = IGrantExpiryStore.DefaultPageSize,
        CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        // Keyset page on (valid_to, id) only: rows that are not due yet never hold due rows outside a fixed window.
        cmd.CommandText = @"SELECT c.id, c.table_id, c.consent_request_id, c.effect, c.grantee_type,
       c.grantee_sid, c.valid_from, c.valid_to,
       c.is_revoked, t.source_name, t.schema_name, t.table_name,
       c.renewal_count,
       c.grant_source, c.grant_record_seq, c.profile_assignment_id, c.expiry_notice_stage, c.grant_kind, c.approver_capacity, c.self_grant, c.target_columns,
       r.workflow_mode, r.external_system_id
FROM CONSENTS c
JOIN TABLES t ON c.table_id = t.id
LEFT JOIN CONSENT_REQUESTS r ON r.id = c.consent_request_id
WHERE c.is_revoked = 0 AND c.expiry_notice_stage < @maxStage AND c.valid_to > @now AND c.valid_to <= @horizon
  AND (c.valid_to > @afterAt OR (c.valid_to = @afterAt AND c.id > @afterId))
ORDER BY c.valid_to, c.id OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY";
        cmd.AddBound("@now", UtcTimestamp.ToDb(now));
        cmd.AddBound("@horizon", UtcTimestamp.ToDb(horizon));
        cmd.AddBound("@maxStage", maxStage, DbType.Int32);
        cmd.AddBound("@limit", limit, DbType.Int32);
        cmd.AddBound("@afterAt", UtcTimestamp.ToDb(after?.At ?? now));
        cmd.AddBound("@afterId", after?.Id ?? string.Empty);

        return await ReadExpiringGrantCandidatesAsync(cmd, ct).ConfigureAwait(false);
    }

    public async Task<bool> MarkReminderStageSentAsync(
        ExpiringGrantCandidate candidate,
        int stage,
        DateTimeOffset sentAt,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        if (stage < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(stage), "Reminder stage must be positive.");
        }

        var consent = candidate.Consent;

        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            int updated;
            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = @"UPDATE CONSENTS
SET expiry_notice_stage = @stage
WHERE id = @id AND is_revoked = 0 AND expiry_notice_stage < @stage";
                cmd.AddBound("@stage", stage, DbType.Int32);
                cmd.AddBound("@id", consent.Id.ToString("D"));
                updated = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            if (updated == 0)
            {
                await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                return false;
            }

            await EnlistAuditEventAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.GrantExpiringNoticeSent,
                ActorSid = new Sid("SYSTEM"),
                TargetTable = consent.TableIdentifier.ToString(),
                Decision = "EXPIRING_NOTICE",
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = JsonSerializer.Serialize(new { consentId = consent.Id, validUntil = consent.ValidTo, stage })
            }, tx, ct).ConfigureAwait(false);

            var payload = ConsentEventPayloads.ForGrant(
                consent,
                candidate.WorkflowMode,
                1,
                "EXPIRING",
                sentAt,
                stage);
            var eventId = Guid.NewGuid();
            await AppendConsentEventInTransactionAsync(
                conn,
                tx,
                new ConsentEventWrite(
                    eventId,
                    ConsentEventTypes.GrantExpiring,
                    consent.Id.ToString("D"),
                    ConsentEventPayloads.Serialize(payload),
                    sentAt,
                    candidate.ExternalSystemId),
                ct).ConfigureAwait(false);

            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return true;
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<IReadOnlyList<ExpiringGrantCandidate>> GetExpiredGrantsWithoutRecordAsync(
        DateTimeOffset now,
        CancellationToken ct = default)
    {
        var isPg = _dialect is PostgreSqlGovernanceDialect;
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = isPg
            ? @"SELECT c.id, c.table_id, c.consent_request_id, c.effect, c.grantee_type,
       c.grantee_sid, c.valid_from, c.valid_to,
       c.is_revoked, t.source_name, t.schema_name, t.table_name,
       c.renewal_count,
       c.grant_source, c.grant_record_seq, c.profile_assignment_id, c.expiry_notice_stage, c.grant_kind, c.approver_capacity, c.self_grant, c.target_columns,
       r.workflow_mode, r.external_system_id
FROM CONSENTS c
JOIN TABLES t ON c.table_id = t.id
LEFT JOIN CONSENT_REQUESTS r ON r.id = c.consent_request_id
WHERE c.is_revoked = 0 AND c.valid_to <= @now
  AND NOT EXISTS (
      SELECT 1 FROM GRANT_RECORDS gr
      WHERE gr.consent_id = c.id AND gr.record_type = 'EXPIRED'
  )
ORDER BY c.valid_to
LIMIT 500"
            : @"SELECT TOP (500) c.id, c.table_id, c.consent_request_id, c.effect, c.grantee_type,
       c.grantee_sid, c.valid_from, c.valid_to,
       c.is_revoked, t.source_name, t.schema_name, t.table_name,
       c.renewal_count,
       c.grant_source, c.grant_record_seq, c.profile_assignment_id, c.expiry_notice_stage, c.grant_kind, c.approver_capacity, c.self_grant, c.target_columns,
       r.workflow_mode, r.external_system_id
FROM dbo.CONSENTS c
JOIN dbo.TABLES t ON c.table_id = t.id
LEFT JOIN dbo.CONSENT_REQUESTS r ON r.id = c.consent_request_id
WHERE c.is_revoked = 0 AND c.valid_to <= @now
  AND NOT EXISTS (
      SELECT 1 FROM dbo.GRANT_RECORDS gr
      WHERE gr.consent_id = c.id AND gr.record_type = 'EXPIRED'
  )
ORDER BY c.valid_to";
        cmd.AddBound("@now", UtcTimestamp.ToDb(now));

        return await ReadExpiringGrantCandidatesAsync(cmd, ct).ConfigureAwait(false);
    }

    public async Task<bool> RecordGrantExpiryAsync(
        ExpiringGrantCandidate candidate,
        DateTimeOffset expiredAt,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        var consent = candidate.Consent;
        var grantWriter = RequireGrantWriter();

        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            // Lock and re-check the consent: a revoke or renewal committed after the sweep listed it wins (no EXPIRED after REVOKED).
            await using (var lockCmd = conn.CreateCommand())
            {
                lockCmd.Transaction = tx;
                lockCmd.CommandText = _dialect is PostgreSqlGovernanceDialect
                    ? "SELECT 1 FROM CONSENTS WHERE id = @id AND is_revoked = 0 AND valid_to <= @expiredAt FOR UPDATE"
                    : "SELECT 1 FROM CONSENTS WITH (UPDLOCK, ROWLOCK) WHERE id = @id AND is_revoked = 0 AND valid_to <= @expiredAt";
                lockCmd.AddBound("@id", consent.Id.ToString("D"));
                lockCmd.AddBound("@expiredAt", UtcTimestamp.ToDb(expiredAt));
                if (await lockCmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is null)
                {
                    await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                    return false;
                }
            }

            await using (var existsCmd = conn.CreateCommand())
            {
                existsCmd.Transaction = tx;
                existsCmd.CommandText = @"SELECT COUNT(*) FROM GRANT_RECORDS
WHERE consent_id = @consentId AND record_type = 'EXPIRED'";
                existsCmd.AddBound("@consentId", consent.Id.ToString("D"));
                var count = Convert.ToInt64(await existsCmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
                if (count > 0)
                {
                    await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                    return false;
                }
            }

            var granteeRef = consent.GranteeSid?.Value ?? string.Empty;
            var requestedBy = consent.CreatedBySid is { } creatorSid && !string.IsNullOrWhiteSpace(creatorSid.Value)
                ? creatorSid.Value
                : "SYSTEM";
            var input = new GrantRecordInput(
                JsonSerializer.Serialize(new { table = consent.TableIdentifier.ToString(), granteeType = PersistedVocabularies.GrantLedgerGranteeType.ToStored(consent.GranteeType) }),
                requestedBy,
                JsonSerializer.Serialize(new { consentId = consent.Id, reason = "EXPIRED" }),
                expiredAt,
                consent.TableIdentifier.ToString(),
                PersistedVocabularies.GrantLedgerGranteeType.ToStored(consent.GranteeType),
                granteeRef,
                consent.ConsentRequestId,
                consent.GrantSource,
                consent.ProfileAssignmentId,
                consent.ValidFrom,
                consent.ValidTo,
                GrantRecordType.Expired);

            await grantWriter.RecordExpiryAsync(tx, consent, input, ct).ConfigureAwait(false);

            await EnlistAuditEventAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.GrantExpired,
                ActorSid = new Sid("SYSTEM"),
                TargetTable = consent.TableIdentifier.ToString(),
                Decision = "EXPIRED",
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = JsonSerializer.Serialize(new { consentId = consent.Id, validUntil = consent.ValidTo })
            }, tx, ct).ConfigureAwait(false);

            var payload = ConsentEventPayloads.ForGrant(
                consent,
                candidate.WorkflowMode,
                1,
                "EXPIRED",
                expiredAt);
            await AppendConsentEventInTransactionAsync(
                conn,
                tx,
                new ConsentEventWrite(
                    Guid.NewGuid(),
                    ConsentEventTypes.GrantExpired,
                    consent.Id.ToString("D"),
                    ConsentEventPayloads.Serialize(payload),
                    expiredAt,
                    candidate.ExternalSystemId),
                ct).ConfigureAwait(false);

            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }

        await (consent.IsPatternGrant || string.IsNullOrWhiteSpace(consent.TableIdentifier.TableName)
            ? _writeInvalidator.InvalidateWideAsync(ct: ct)
            : _writeInvalidator.InvalidateTablesAsync([consent.TableIdentifier], metadataInvalidator: InvalidateTableMetadata, ct: ct)).ConfigureAwait(false);
        return true;
    }

    public async Task<IReadOnlyList<ConsentRequest>> GetOpenPendingRequestsAsync(
        DateTimeOffset requestedAtOrBefore,
        GrantExpirySweepCursor? after = null,
        int limit = IGrantExpiryStore.DefaultPageSize,
        CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        // Only requests old enough to be due, keyset-paged on (requested_at, id): long-timeout routes never hide due requests.
        cmd.CommandText = @"SELECT r.id, r.table_id, r.requester_sid, r.requested_grantee_type, r.requested_grantee_ref,
       r.business_justification, r.status, r.requested_at, r.requested_valid_to,
       t.source_name, t.schema_name, t.table_name,
       r.requester_identifiers_json, r.context_json, r.requested_write_rules_json,
       r.version, r.workflow_mode, r.external_system_id, r.external_reference, r.requested_valid_from, r.updated_at, r.request_kind, r.profile_id, r.grant_kind, r.target_columns, r.container_kind, r.container_id, r.approver_capacity, r.self_grant, r.bundle_id, r.decided_by, r.decided_at
FROM CONSENT_REQUESTS r LEFT JOIN TABLES t ON r.table_id = t.id
WHERE r.status IN ('PENDING', 'PENDING_SECOND_APPROVAL', 'PENDING_EXTERNAL_APPROVAL') AND r.requested_at <= @requestedAtOrBefore
  AND (r.requested_at > @afterAt OR (r.requested_at = @afterAt AND r.id > @afterId))
ORDER BY r.requested_at, r.id OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY";
        cmd.AddBound("@requestedAtOrBefore", UtcTimestamp.ToDb(requestedAtOrBefore));
        cmd.AddBound("@limit", limit, DbType.Int32);
        cmd.AddBound("@afterAt", UtcTimestamp.ToDb(after?.At ?? new DateTimeOffset(1900, 1, 1, 0, 0, 0, TimeSpan.Zero)));
        cmd.AddBound("@afterId", after?.Id ?? string.Empty);

        var list = new List<ConsentRequest>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(ReadConsentRequestRow(reader));
        }

        return list;
    }

    public async Task<bool> ExpirePendingRequestAsync(
        ConsentRequest request,
        DateTimeOffset expiredAt,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            int updated;
            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = @"UPDATE CONSENT_REQUESTS
SET status = 'EXPIRED', version = version + 1, updated_at = @now
WHERE id = @id
  AND status IN ('PENDING', 'PENDING_SECOND_APPROVAL', 'PENDING_EXTERNAL_APPROVAL')";
                cmd.AddBound("@now", expiredAt.ToUniversalTime(), DbType.DateTimeOffset);
                cmd.AddBound("@id", request.Id.ToString("D"));
                updated = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            if (updated == 0)
            {
                await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                return false;
            }

            var nextVersion = (request.Version <= 0 ? 1 : request.Version) + 1;

            await EnlistAuditEventAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.ConsentRequestExpired,
                ActorSid = new Sid("SYSTEM"),
                TargetTable = request.TableIdentifier.ToString(),
                Decision = "EXPIRED",
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = JsonSerializer.Serialize(new { requestId = request.Id })
            }, tx, ct).ConfigureAwait(false);

            var payload = new ConsentThinEventPayload(
                request.Id,
                null,
                request.TableIdentifier.ToString(),
                "EXPIRED",
                nextVersion,
                request.WorkflowMode.ToSqlString(),
                expiredAt,
                new ConsentEventLinks($"{ApiRoutes.Consents}/requests/{request.Id}", ApiRoutes.Consents + "/events"));
            await AppendConsentEventInTransactionAsync(
                conn,
                tx,
                new ConsentEventWrite(
                    Guid.NewGuid(),
                    ConsentEventTypes.RequestExpired,
                    request.Id.ToString("D"),
                    ConsentEventPayloads.Serialize(payload),
                    expiredAt,
                    request.ExternalSystemId),
                ct).ConfigureAwait(false);

            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return true;
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    internal static async Task<IReadOnlyList<ExpiringGrantCandidate>> ReadExpiringGrantCandidatesAsync(
        DbCommand cmd,
        CancellationToken ct)
    {
        var results = new List<ExpiringGrantCandidate>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var granteeSidStr = reader.IsDBNull(5) ? null : reader.GetString(5);
            var consent = ConsentWorkflowSql.BuildConsent(
                Guid.Parse(reader.GetString(0)),
                Guid.Parse(reader.GetString(1)),
                new TableIdentifier(reader.GetString(9), reader.GetString(10), reader.GetString(11)),
                reader.IsDBNull(2) ? null : Guid.Parse(reader.GetString(2)),
                PersistedVocabularies.ConsentEffect.FromStored(reader.GetString(3)),
                PersistedVocabularies.GranteeType.FromStored(reader.GetString(4)),
                !string.IsNullOrEmpty(granteeSidStr) ? new Sid(granteeSidStr) : (Sid?)null,
                ConsentWorkflowSql.ReadOptionalTimestamp(reader, 6) ?? DateTimeOffset.UnixEpoch,
                ConsentWorkflowSql.ReadOptionalTimestamp(reader, 7) ?? DateTimeOffset.MaxValue,
                Convert.ToInt32(reader.GetValue(8), CultureInfo.InvariantCulture) != 0,
                reader,
                13,
                Convert.ToInt32(reader.GetValue(12), CultureInfo.InvariantCulture));
            var workflowMode = ConsentWorkflowSql.ReadWorkflowMode(reader, 21);
            var externalSystemId = ConsentWorkflowSql.ReadOptionalGuid(reader, 22);
            results.Add(new ExpiringGrantCandidate(consent, workflowMode, externalSystemId));
        }

        return results;
    }

    private static ConsentRequest ReadConsentRequestRow(DbDataReader reader)
    {
        var ids = reader.IsDBNull(12)
            ? new List<string>()
            : JsonSerializer.Deserialize<List<string>>(reader.GetString(12)) ?? new List<string>();
        var writeRules = reader.IsDBNull(14)
            ? Array.Empty<WriteRule>()
            : (IReadOnlyList<WriteRule>)(JsonSerializer.Deserialize<List<WriteRule>>(reader.GetString(14)) ?? new List<WriteRule>());
        return ConsentWorkflowSql.BuildConsentRequest(
            reader,
            Guid.Parse(reader.GetString(0)),
            ConsentWorkflowSql.ReadOptionalGuid(reader, 1) ?? Guid.Empty,
            new Sid(reader.GetString(2)),
            PersistedVocabularies.GranteeType.FromStored(reader.GetString(3)),
            reader.GetString(4),
            reader.GetString(5),
            reader.GetString(6),
            ConsentWorkflowSql.ReadOptionalTimestamp(reader, 7) ?? DateTimeOffset.UnixEpoch,
            ConsentWorkflowSql.ReadOptionalTimestamp(reader, 8) ?? DateTimeOffset.UnixEpoch,
            reader.IsDBNull(9) ? default : new TableIdentifier(reader.GetString(9), reader.GetString(10), reader.GetString(11)),
            ids,
            reader.IsDBNull(13) ? null : reader.GetString(13),
            writeRules,
            true,
            15);
    }
}
