namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Grants;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Logging;

public partial class GovernanceRepository
{
    internal static class ConsentGrantPostgreSql
    {
        public const string RevokeTarget = @"SELECT t.source_name, t.schema_name, t.table_name, c.tenant_id, c.grantee_type, c.grantee_sid, c.is_revoked, c.grant_source, c.consent_request_id, c.profile_assignment_id, c.valid_from, c.valid_to, c.table_id, c.effect, c.object_pattern, c.data_source
                                FROM CONSENTS c 
                                LEFT JOIN TABLES t ON c.table_id = t.id
                                WHERE c.id = @id
                                FOR UPDATE OF c";
    }

    internal static class ConsentGrantSqlServer
    {
        public const string RevokeTarget = @"SELECT t.source_name, t.schema_name, t.table_name, c.tenant_id, c.grantee_type, c.grantee_sid, c.is_revoked, c.grant_source, c.consent_request_id, c.profile_assignment_id, c.valid_from, c.valid_to, c.table_id, c.effect, c.object_pattern, c.data_source
                                FROM CONSENTS c WITH (UPDLOCK, ROWLOCK)
                                LEFT JOIN TABLES t ON c.table_id = t.id
                                WHERE c.id = @id";
    }

    private string RevokeTargetSql => _dialect is PostgreSqlGovernanceDialect
        ? ConsentGrantPostgreSql.RevokeTarget
        : ConsentGrantSqlServer.RevokeTarget;

    internal const string PrunedByManifestReason = "PRUNED_BY_MANIFEST";

    public Task ReplaceConsentsAsync(
        IReadOnlyList<Guid> revokeConsentIds,
        IReadOnlyList<Consent> create,
        Sid actor,
        string reason,
        ConsentRevocationAuthority authority,
        IReadOnlyList<AuditLogEntry>? auditEntries = null,
        CancellationToken ct = default) =>
        ReplaceConsentsCoreAsync(revokeConsentIds, create, actor, reason, authority, auditEntries, null, null, null, ct);

    public Task ReplaceConsentsAsync(
        IReadOnlyList<Guid> revokeConsentIds,
        IReadOnlyList<Consent> create,
        Sid actor,
        string reason,
        ConsentRevocationAuthority authority,
        IReadOnlyList<AuditLogEntry>? auditEntries,
        IReadOnlySet<Guid>? prunedConsentIds,
        string? pruneReason = null,
        CancellationToken ct = default) =>
        ReplaceConsentsCoreAsync(revokeConsentIds, create, actor, reason, authority, auditEntries, null, prunedConsentIds, pruneReason, ct);

    public Task ReplaceConsentsAsync(
        IReadOnlyList<Guid> revokeConsentIds,
        IReadOnlyList<Consent> create,
        Sid actor,
        string reason,
        ConsentRevocationAuthority authority,
        IReadOnlyList<AuditLogEntry>? auditEntries,
        IReadOnlyList<ConsentDescriptionUpdate>? descriptionUpdates,
        CancellationToken ct = default) =>
        ReplaceConsentsCoreAsync(revokeConsentIds, create, actor, reason, authority, auditEntries, descriptionUpdates, null, null, ct);

    public Task ReplaceConsentsAsync(
        IReadOnlyList<Guid> revokeConsentIds,
        IReadOnlyList<Consent> create,
        Sid actor,
        string reason,
        ConsentRevocationAuthority authority,
        IReadOnlyList<AuditLogEntry>? auditEntries,
        IReadOnlyList<ConsentDescriptionUpdate>? descriptionUpdates,
        IReadOnlySet<Guid>? prunedConsentIds,
        string? pruneReason = null,
        CancellationToken ct = default) =>
        ReplaceConsentsCoreAsync(revokeConsentIds, create, actor, reason, authority, auditEntries, descriptionUpdates, prunedConsentIds, pruneReason, ct);

    private async Task ReplaceConsentsCoreAsync(
        IReadOnlyList<Guid> revokeConsentIds,
        IReadOnlyList<Consent> create,
        Sid actor,
        string reason,
        ConsentRevocationAuthority authority,
        IReadOnlyList<AuditLogEntry>? auditEntries,
        IReadOnlyList<ConsentDescriptionUpdate>? descriptionUpdates,
        IReadOnlySet<Guid>? prunedConsentIds,
        string? pruneReason,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(revokeConsentIds);
        ArgumentNullException.ThrowIfNull(create);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        var hasPruned = prunedConsentIds is { Count: > 0 };
        if ((revokeConsentIds.Count > 0 || hasPruned) && string.IsNullOrWhiteSpace(actor.Value))
        {
            throw new ArgumentException("Actor SID is required.", nameof(actor));
        }

        var effectiveAuthority = authority ?? ConsentRevocationAuthority.FromPrincipal(null);
        var effectivePruneReason = string.IsNullOrWhiteSpace(pruneReason) ? PrunedByManifestReason : pruneReason;

        foreach (var c in create)
        {
            ArgumentNullException.ThrowIfNull(c);
            StoredTenant.RequireWritable(c.TenantId);
            TenantScope.RequireTenant(c.TenantId, nameof(GovernanceTable.Consents));
            c.Validate();
        }

        if (descriptionUpdates != null)
        {
            foreach (var u in descriptionUpdates)
            {
                TenantScope.RequireTenant(u.Tenant, nameof(GovernanceTable.Consents));
                StoredTenant.RequireWritable(u.Tenant);
            }
        }

        var allRevokeIds = hasPruned
            ? revokeConsentIds.Concat(prunedConsentIds!).Distinct()
            : revokeConsentIds.Distinct();

        var tables = new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase);
        Autheris.Application.Catalog.CatalogVersion? patternVersion = null;
        TenantId? touchedTenant = null;
        var multipleTenants = false;
        void RecordTenant(TenantId tenant)
        {
            if (touchedTenant is null)
            {
                touchedTenant = tenant;
            }
            else if (touchedTenant.Value != tenant)
            {
                multipleTenants = true;
            }
        }

        var revokedEvents = new List<PendingGrantRevokedEvent>();
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            foreach (var id in allRevokeIds)
            {
                var isPruned = hasPruned && prunedConsentIds!.Contains(id);
                var effectiveReason = isPruned ? effectivePruneReason : reason;
                var revoked = await RevokeConsentInTransactionAsync(
                    conn,
                    tx,
                    id,
                    actor,
                    effectiveReason,
                    effectiveAuthority,
                    requireDeclarativeForPrune: isPruned,
                    revokedEvents,
                    ct).ConfigureAwait(false);
                if (revoked is { } r)
                {
                    RecordTenant(r.Tenant);
                    tables[r.Table.ToString().ToLowerInvariant()] = r.Table;
                }
            }

            foreach (var c in create)
            {
                await InsertConsentCoreAsync(conn, tx, c, ct).ConfigureAwait(false);
                RecordTenant(c.TenantId);
                tables[c.TableIdentifier.ToString().ToLowerInvariant()] = c.TableIdentifier;
            }

            // A pattern consent has no table (empty identifier): its create or revoke advances the catalog version instead of an epoch.
            var patternTouched = tables.Values.Any(static t => string.IsNullOrWhiteSpace(t.TableName));
            tables = tables.Where(static kv => !string.IsNullOrWhiteSpace(kv.Value.TableName)).ToDictionary(StringComparer.OrdinalIgnoreCase);

            if (descriptionUpdates != null)
            {
                foreach (var update in descriptionUpdates)
                {
                    await UpdateConsentDescriptionInTransactionAsync(conn, tx, update, ct).ConfigureAwait(false);
                }
            }

            if (auditEntries != null)
            {
                foreach (var entry in auditEntries)
                {
                    await RecordAuditEventAsync(entry, tx, ct).ConfigureAwait(false);
                }
            }

            foreach (var table in tables.Values)
            {
                await IncrementTableEpochInternalAsync(conn, tx, table, ct).ConfigureAwait(false);
            }

            patternVersion = patternTouched ? await BumpCatalogVersionInternalAsync(conn, tx, 0, 1, ct).ConfigureAwait(false) : null;
            await EmitGrantRevokedEventsInTransactionAsync(conn, tx, revokedEvents, ct).ConfigureAwait(false);
            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(await FailRevokeTransactionAsync(conn, tx, actor, ex, ct).ConfigureAwait(false));
            throw;
        }

        var notifyTenant = multipleTenants ? null : touchedTenant;
        if (patternVersion is { } version)
            await _writeInvalidator.InvalidateWideAsync(notifyTenant, version, ct: ct).ConfigureAwait(false);
        if (tables.Count > 0)
            await _writeInvalidator.InvalidateTablesAsync(notifyTenant, tables.Values, metadataInvalidator: InvalidateMetadataAndTestHook, ct: ct).ConfigureAwait(false);
    }

    private void InvalidateMetadataAndTestHook(string key) { _metadataInvalidator?.Invoke(key); InvalidateTableMetadata(key); }

    private Task<bool> UpdateConsentDescriptionInTransactionAsync(DbConnection conn, DbTransaction tx, ConsentDescriptionUpdate update, CancellationToken ct) =>
        ConsentGrantSqlCore.UpdateDescriptionAsync(conn, tx, update, TimeProvider.System, ct);

    public async Task<bool> UpdateConsentDescriptionWithAuditAsync(Guid consentId, TenantId tenant, string? description, AuditLogEntry audit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(audit);
        TenantScope.RequireTenant(tenant, nameof(GovernanceTable.Consents));
        StoredTenant.RequireWritable(tenant);

        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            if (!await UpdateConsentDescriptionInTransactionAsync(conn, tx, new ConsentDescriptionUpdate(consentId, tenant, description), ct).ConfigureAwait(false))
            {
                await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                return false;
            }

            await RecordAuditEventAsync(audit, tx, ct).ConfigureAwait(false);
            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return true;
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    public async Task RevokeConsentAsync(
        Guid consentId,
        Sid revokedBySid,
        string reason,
        ConsentRevocationAuthority authority,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(revokedBySid.Value))
        {
            throw new ArgumentException("Actor SID is required.", nameof(revokedBySid));
        }

        var effectiveAuthority = authority ?? ConsentRevocationAuthority.FromPrincipal(null);

        (TableIdentifier Table, TenantId Tenant)? revoked;
        Autheris.Application.Catalog.CatalogVersion? patternVersion = null;
        var revokedEvents = new List<PendingGrantRevokedEvent>(1);
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            revoked = await RevokeConsentInTransactionAsync(
                conn, tx, consentId, revokedBySid, reason, effectiveAuthority, requireDeclarativeForPrune: false, revokedEvents, ct).ConfigureAwait(false);
            if (revoked is { } target)
            {
                // A pattern grant has no table epoch: like its creation, its revoke advances the catalog version (part of every cached decision).
                patternVersion = string.IsNullOrWhiteSpace(target.Table.TableName) ? await BumpCatalogVersionInternalAsync(conn, tx, 0, 1, ct).ConfigureAwait(false) : null;
                await (patternVersion is null ? IncrementTableEpochInternalAsync(conn, tx, target.Table, ct) : Task.CompletedTask).ConfigureAwait(false);
            }

            await EmitGrantRevokedEventsInTransactionAsync(conn, tx, revokedEvents, ct).ConfigureAwait(false);
            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(await FailRevokeTransactionAsync(conn, tx, revokedBySid, ex, ct).ConfigureAwait(false));
            throw;
        }

        if (patternVersion is { } version)
            await _writeInvalidator.InvalidateWideAsync(revoked?.Tenant, version, ct: ct).ConfigureAwait(false);
        else if (revoked is { } committed)
            await _writeInvalidator.InvalidateTablesAsync(committed.Tenant, [committed.Table], metadataInvalidator: InvalidateTableMetadata, ct: ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Rolls a failed revoke transaction back and returns the exception to throw: a tenant refusal and an approver denial leave their
    /// audit entry (the denial surfaces as <see cref="ConsentRevocationForbiddenException"/>), anything else is rethrown unchanged.
    /// </summary>
    private async Task<Exception> FailRevokeTransactionAsync(DbConnection conn, DbTransaction tx, Sid actor, Exception error, CancellationToken ct)
    {
        await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
        switch (error)
        {
            case ConsentTenantIntegrityException refusal:
                await RecordTenantRefusalAuditAsync(conn, actor, refusal, ct).ConfigureAwait(false);
                return refusal;
            case RevocationDenialCaptureException denial:
                await RecordRevocationDenialAuditAsync(conn, actor, denial, ct).ConfigureAwait(false);
                return new ConsentRevocationForbiddenException();
            default:
                return error;
        }
    }

    private async Task RecordTenantRefusalAuditAsync(DbConnection conn, Sid actor, ConsentTenantIntegrityException refusal, CancellationToken ct)
    {
        _logger?.LogWarning("Consent tenant integrity refusal {Code} for consent {ConsentId}.", ConsentTenantIntegrityException.Code, refusal.ConsentId);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            await RecordAuditEventAsync(ConsentTenantRefusalAudit.Build(actor, refusal), tx, ct).ConfigureAwait(false);
            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    private sealed class RevocationDenialCaptureException(Guid consentId, TenantId tenantId, TableIdentifier table)
        : Exception(ConsentRevocationForbiddenException.FixedMessage)
    {
        public Guid ConsentId { get; } = consentId;
        public TenantId TenantId { get; } = tenantId;
        public TableIdentifier Table { get; } = table;
    }

    private async Task RecordRevocationDenialAuditAsync(DbConnection conn, Sid actor, RevocationDenialCaptureException denial, CancellationToken ct)
    {
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            await RecordAuditEventAsync(new AuditLogEntry
            {
                TenantId = denial.TenantId,
                EventType = AuditEventTypes.ConsentDenied,
                ActorSid = actor,
                TargetTable = denial.Table.ToString(),
                Decision = "DENY",
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                {
                    ConsentId = denial.ConsentId,
                    Operation = "REVOKE"
                })
            }, tx, ct).ConfigureAwait(false);
            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<(TableIdentifier Table, TenantId Tenant)?> RevokeConsentInTransactionAsync(
        DbConnection conn,
        DbTransaction tx,
        Guid consentId,
        Sid actor,
        string reason,
        ConsentRevocationAuthority authority,
        bool requireDeclarativeForPrune,
        List<PendingGrantRevokedEvent> revokedEvents,
        CancellationToken ct)
    {
        var grantWriter = RequireGrantWriter();
        if (string.IsNullOrWhiteSpace(actor.Value))
        {
            throw new ArgumentException("Actor SID is required.", nameof(actor));
        }

        var effectiveAuthority = authority ?? ConsentRevocationAuthority.FromPrincipal(null);

        var target = await ConsentGrantSqlCore.ReadRevokeTargetAsync(conn, tx, RevokeTargetSql, consentId, actor, ct).ConfigureAwait(false);
        if (target is not { } found)
        {
            throw new KeyNotFoundException($"Consent with ID '{consentId}' does not exist.");
        }

        TableIdentifier? tableId = found.Table;
        var isPattern = !string.IsNullOrWhiteSpace(found.ObjectPattern);
        if (!effectiveAuthority.TryCheckTenantAccess(found.TenantRaw, out var isAdminForTenant, out var denialTenant))
        {
            throw new KeyNotFoundException($"Consent with ID '{consentId}' does not exist.");
        }

        // Container owners revoke through the grant revoke authority (verified tenant authority); there is no per-table owner fallback here.
        var isAuthorized = isAdminForTenant
                           || (!requireDeclarativeForPrune && found.IsGranteeSelf)
                           || (isPattern && await IsAuthorizedApproverForPatternConsentAsync(conn, tx, consentId, actor, ct).ConfigureAwait(false));
        if (!isAuthorized)
        {
            throw new RevocationDenialCaptureException(consentId, denialTenant, tableId.Value);
        }

        if (found.AlreadyRevoked)
        {
            return null;
        }

        if (requireDeclarativeForPrune && !string.Equals(found.RawGrantSource, "DECLARATIVE", StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Consent '{consentId}' is not a declarative grant and cannot be pruned.");
        }

        var scopeLabel = isPattern ? found.ObjectPattern! : tableId.Value.ToString();
        var tenant = ConsentGrantSqlCore.ResolveConsentTenant(found.TenantRaw, consentId, scopeLabel);
        var now = TimeProvider.System.GetUtcNow();

        if (!await ConsentGrantSqlCore.MarkRevokedAsync(conn, tx, consentId, actor, reason, now, ct).ConfigureAwait(false))
        {
            return null;
        }

        await ConsentGrantSqlCore.RecordRevokedGrantAsync(grantWriter, tx, consentId, tableId.Value, tenant, found, actor, reason, now, ct).ConfigureAwait(false);

        await RecordAuditEventAsync(new AuditLogEntry
        {
            TenantId = tenant,
            EventType = "CONSENT_REVOKED",
            ActorSid = actor,
            TargetTable = scopeLabel,
            Decision = ConsentGrantSqlCore.RevokedDecision,
            TraceId = Guid.NewGuid().ToString("N"),
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                ConsentId = consentId,
                Reason = reason,
                Capacity = effectiveAuthority.DescribeCapacity(isAdminForTenant, found.IsGranteeSelf)
            })
        }, tx, ct).ConfigureAwait(false);

        revokedEvents.Add(new PendingGrantRevokedEvent(consentId, tenant, tableId.Value, now));

        return (tableId.Value, tenant);
    }

    /// <summary>
    /// Appends the grant.revoked events of a revoke transaction after all its other writes (grant ledger, table epochs, catalog
    /// version): the tenant consent event lock is the last lock of every transaction that appends an event, as in a decision, so a
    /// revoke and a decision on the same table never wait on each other in opposite order. Two phases: every routing read happens
    /// before the first append, so no read follows the event lock. With <paramref name="requireRoutingRow"/> a consent that is not
    /// found for its tenant throws (the transaction rolls back) instead of degrading to an internal event.
    /// </summary>
    private async Task EmitGrantRevokedEventsInTransactionAsync(
        DbConnection conn, DbTransaction tx, IReadOnlyList<PendingGrantRevokedEvent> revokedEvents, CancellationToken ct, bool requireRoutingRow = false)
    {
        var writes = new List<ConsentEventWrite>(revokedEvents.Count);
        foreach (var revoked in revokedEvents)
        {
            writes.Add(await BuildGrantEventWriteAsync(
                conn, tx, ConsentEventTypes.GrantRevoked, "REVOKED", revoked.ConsentId, revoked.ConsentId, revoked.Tenant, revoked.Table,
                revoked.OccurredAt, previousGrantId: null, requireRoutingRow, ct).ConfigureAwait(false));
        }

        for (var i = 0; i < writes.Count; i++)
        {
            await AppendConsentEventInTransactionAsync(conn, tx, writes[i], revokedEvents[i].Tenant, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Appends grant.renewed for the renewed grant as the last writes of the supersede transaction. Routing comes from the superseded
    /// grant's origin request (the renewed row may carry none); a missing routing row throws so the supersede rolls back.
    /// </summary>
    private async Task EmitGrantRenewedEventInTransactionAsync(
        DbConnection conn, DbTransaction tx, Guid renewedConsentId, Guid supersededConsentId, TenantId tenant, TableIdentifier tableId,
        DateTimeOffset occurredAt, CancellationToken ct)
    {
        var write = await BuildGrantEventWriteAsync(
            conn, tx, ConsentEventTypes.GrantRenewed, "ACTIVE", renewedConsentId, supersededConsentId, tenant, tableId, occurredAt,
            previousGrantId: supersededConsentId, requireRoutingRow: true, ct).ConfigureAwait(false);
        await AppendConsentEventInTransactionAsync(conn, tx, write, tenant, ct).ConfigureAwait(false);
    }

    private async Task<bool> IsAuthorizedApproverForPatternConsentAsync(
        DbConnection conn, DbTransaction tx, Guid consentId, Sid approverSid, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = @"SELECT COUNT(*)
                            FROM CONSENT_APPROVING_OWNERS cao
                            WHERE cao.consent_id = @cid
                              AND UPPER(cao.owner_sid) = UPPER(@apprSid)";
        cmd.AddBound("@cid", consentId.ToString("D"));
        cmd.AddBound("@apprSid", approverSid.Value);
        var count = Convert.ToInt64(await ExecuteScalarAsync(cmd, "ConsentGrants.CheckPatternApprovers", ct).ConfigureAwait(false));
        return count > 0;
    }

    private static async Task<ConsentEventWrite> BuildGrantEventWriteAsync(
        DbConnection conn,
        DbTransaction tx,
        string eventType,
        string status,
        Guid grantId,
        Guid routingConsentId,
        TenantId tenant,
        TableIdentifier tableId,
        DateTimeOffset occurredAt,
        Guid? previousGrantId,
        bool requireRoutingRow,
        CancellationToken ct)
    {
        Guid? requestId = null;
        var workflowMode = ConsentWorkflowMode.Internal;
        Guid? externalSystemId = null;
        var found = false;

        await using (var cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = @"SELECT r.id, r.workflow_mode, r.external_system_id
FROM CONSENTS c
LEFT JOIN CONSENT_REQUESTS r ON r.id = c.consent_request_id AND r.tenant_id = c.tenant_id
WHERE c.id = @id AND c.tenant_id = @tenant";
            cmd.AddBound("@id", routingConsentId.ToString("D"));
            cmd.AddBound("@tenant", tenant.Value);
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                found = true;
                requestId = ConsentWorkflowSql.ReadOptionalGuid(reader, 0);
                workflowMode = ConsentWorkflowSql.ReadWorkflowMode(reader, 1);
                externalSystemId = ConsentWorkflowSql.ReadOptionalGuid(reader, 2);
            }
        }

        if (!found && requireRoutingRow)
        {
            throw new InvalidOperationException("The consent event routing row was not found for the tenant.");
        }

        var payload = new ConsentThinEventPayload(
            tenant.Value,
            requestId,
            grantId,
            tableId.ToString(),
            status,
            1,
            workflowMode.ToSqlString(),
            occurredAt,
            new ConsentEventLinks(
                $"{ApiRoutes.Consents}/grants/{grantId}",
                ApiRoutes.Consents + "/events"),
            PreviousGrantId: previousGrantId);

        return new ConsentEventWrite(
            tenant.Value,
            Guid.NewGuid(),
            eventType,
            grantId.ToString("D"),
            ConsentEventPayloads.Serialize(payload),
            occurredAt,
            externalSystemId);
    }
}

internal readonly record struct PendingGrantRevokedEvent(Guid ConsentId, TenantId Tenant, TableIdentifier Table, DateTimeOffset OccurredAt);

internal readonly record struct RevokeTarget(
    TableIdentifier Table,
    string? TenantRaw,
    bool IsGranteeSelf,
    bool AlreadyRevoked,
    string? RawGrantSource,
    string? RawGranteeType = null,
    string? RawGranteeSid = null,
    Guid? ConsentRequestId = null,
    Guid? ProfileAssignmentId = null,
    DateTimeOffset? ValidFrom = null,
    DateTimeOffset? ValidTo = null,
    Guid TableId = default,
    string? RawEffect = null,
    string? ObjectPattern = null,
    string? DataSource = null);

internal static class ConsentGrantSqlCore
{
    public const string SelectValidTo = "SELECT valid_to FROM CONSENTS WHERE id = @id AND tenant_id = @t AND is_revoked = 0";
    public const string UpdateDescription = "UPDATE CONSENTS SET description = @d WHERE id = @id AND tenant_id = @t AND is_revoked = 0";
    public const string RevokedDecision = "REVOKED";
    public const string MarkRevoked = @"UPDATE CONSENTS SET is_revoked = 1, revoked_by_sid = @by, revoked_at = @now, revoke_reason = @reason
                                WHERE id = @id AND is_revoked = 0";

    public static async Task<RevokeTarget?> ReadRevokeTargetAsync(
        DbConnection conn, DbTransaction tx, string sql, Guid consentId, Sid actor, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        cmd.AddBound("@id", consentId.ToString());

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        var table = reader.IsDBNull(0) ? default : new TableIdentifier(reader.GetString(0), reader.GetString(1), reader.GetString(2));
        var rawTenant = reader.IsDBNull(3) ? null : reader.GetString(3);
        var granteeType = reader.GetString(4);
        var rawGranteeSid = reader.IsDBNull(5) ? null : reader.GetString(5);
        var isGranteeSelf = (string.Equals(granteeType, "User", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(granteeType, "ServicePrincipal", StringComparison.OrdinalIgnoreCase)) &&
                            rawGranteeSid != null &&
                            new Sid(rawGranteeSid) == actor;
        var isRevoked = reader.GetInt32(6) == 1;
        var rawGrantSource = reader.FieldCount > 7 && !reader.IsDBNull(7) ? reader.GetString(7) : null;
        var consentRequestId = ConsentWorkflowSql.ReadOptionalGuid(reader, 8);
        var profileAssignmentId = ConsentWorkflowSql.ReadOptionalGuid(reader, 9);
        var validFrom = ConsentWorkflowSql.ReadOptionalTimestamp(reader, 10);
        var validTo = ConsentWorkflowSql.ReadOptionalTimestamp(reader, 11);
        var tableId = ConsentWorkflowSql.ReadOptionalGuid(reader, 12) ?? Guid.Empty;
        var rawEffect = ConsentWorkflowSql.ReadOptionalString(reader, 13);
        var objectPattern = ConsentWorkflowSql.ReadOptionalString(reader, 14);
        var dataSource = ConsentWorkflowSql.ReadOptionalString(reader, 15);

        return new RevokeTarget(
            table, rawTenant, isGranteeSelf, isRevoked, rawGrantSource,
            granteeType, rawGranteeSid, consentRequestId, profileAssignmentId, validFrom, validTo, tableId, rawEffect,
            objectPattern, dataSource);
    }

    public static Task RecordRevokedGrantAsync(
        IGrantWriter grantWriter,
        DbTransaction tx,
        Guid consentId,
        TableIdentifier table,
        TenantId tenant,
        RevokeTarget target,
        Sid actor,
        string reason,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var granteeType = GranteeTypeParsing.TryParse(target.RawGranteeType, out var parsedGrantee)
            ? parsedGrantee
            : GranteeType.User;
        var effect = Enum.TryParse<ConsentEffect>(target.RawEffect, true, out var parsedEffect)
            ? parsedEffect
            : ConsentEffect.Allow;
        var grantSource = ConsentWorkflowSqlMapping.ParseGrantSourceOrDefault(target.RawGrantSource);
        var objectId = !string.IsNullOrWhiteSpace(target.ObjectPattern) ? target.ObjectPattern : table.ToString();
        var consent = new Consent
        {
            Id = consentId,
            TableId = target.TableId,
            TableIdentifier = table,
            ConsentRequestId = target.ConsentRequestId,
            Effect = effect,
            TenantId = tenant,
            GranteeType = granteeType,
            GranteeSid = !string.IsNullOrWhiteSpace(target.RawGranteeSid) ? new Sid(target.RawGranteeSid) : (Sid?)null,
            ValidFrom = target.ValidFrom ?? DateTimeOffset.MinValue,
            ValidTo = target.ValidTo ?? DateTimeOffset.MaxValue,
            GrantSource = grantSource,
            ProfileAssignmentId = target.ProfileAssignmentId,
            ObjectPattern = target.ObjectPattern,
            DataSource = target.DataSource
        };
        var input = new GrantRecordInput(
            tenant.Value,
            "{}",
            actor.Value,
            System.Text.Json.JsonSerializer.Serialize(new { Action = RevokedDecision, Reason = reason }),
            now,
            ObjectId: objectId,
            GranteeType: target.RawGranteeType ?? granteeType.ToString(),
            GranteeRef: target.RawGranteeSid ?? consentId.ToString("D"),
            RequestId: target.ConsentRequestId,
            GrantSource: grantSource,
            ProfileAssignmentId: target.ProfileAssignmentId,
            ValidFrom: target.ValidFrom,
            ValidUntil: target.ValidTo,
            RecordType: GrantRecordType.Revoked);
        return grantWriter.RevokeAsync(tx, consent, input, ct);
    }

    public static async Task<bool> UpdateDescriptionAsync(
        DbConnection conn, DbTransaction tx, ConsentDescriptionUpdate update, TimeProvider clock, CancellationToken ct)
    {
        await using (var selCmd = conn.CreateCommand())
        {
            selCmd.Transaction = tx;
            selCmd.CommandText = SelectValidTo;
            selCmd.AddBound("@id", update.ConsentId.ToString());
            selCmd.AddBound("@t", update.Tenant.Value);

            var validToObj = await selCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            if (validToObj is null or DBNull)
            {
                return false;
            }

            if (DateTimeOffset.TryParse(Convert.ToString(validToObj, CultureInfo.InvariantCulture), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var validTo)
                && validTo <= clock.GetUtcNow())
            {
                return false;
            }
        }

        await using var updCmd = conn.CreateCommand();
        updCmd.Transaction = tx;
        updCmd.CommandText = UpdateDescription;
        updCmd.AddBound("@d", (object?)update.Description ?? DBNull.Value);
        updCmd.AddBound("@id", update.ConsentId.ToString());
        updCmd.AddBound("@t", update.Tenant.Value);
        return await updCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) > 0;
    }

    public static async Task MarkRevokedAsync(
        DbConnection conn, DbTransaction tx, Guid consentId, Sid actor, string reason, TimeProvider clock, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = MarkRevoked;
        cmd.AddBound("@id", consentId.ToString());
        cmd.AddBound("@by", actor.Value);
        cmd.AddBound("@now", (clock ?? TimeProvider.System).GetUtcNow().ToString("O"));
        cmd.AddBound("@reason", reason);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public static async Task<bool> MarkRevokedAsync(
        DbConnection conn, DbTransaction tx, Guid consentId, Sid actor, string reason, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = MarkRevoked;
        cmd.AddBound("@id", consentId.ToString());
        cmd.AddBound("@by", actor.Value);
        cmd.AddBound("@now", now.ToString("O"));
        cmd.AddBound("@reason", reason);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) > 0;
    }

    public static TenantId ResolveConsentTenant(string? raw, Guid consentId, string? targetTable)
    {
        if (TenantId.TryParse(raw, out var tenant))
        {
            return tenant;
        }

        throw new ConsentTenantIntegrityException(consentId, targetTable);
    }
}
