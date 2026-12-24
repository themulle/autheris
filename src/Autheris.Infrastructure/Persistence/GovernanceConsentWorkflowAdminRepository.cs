namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Standalone store implementing <see cref="IConsentWorkflowAdminRepository"/> over <see cref="IGovernanceDbSession"/> (#1856).
/// </summary>
public sealed class GovernanceConsentWorkflowAdminRepository(IGovernanceDbSession session) : IConsentWorkflowAdminRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    private const string SelectWorkflowRouteSql = @"SELECT scope_kind, scope_ref, mode, external_system_id, max_duration_days,
       request_timeout_days, require_resolvable_approver, updated_by, updated_at, row_version
FROM CONSENT_WORKFLOW_ROUTES
WHERE scope_kind = @scopeKind AND scope_ref = @scopeRef";

    private const string UpsertWorkflowRoutePgSql = @"INSERT INTO CONSENT_WORKFLOW_ROUTES
(scope_kind, scope_ref, mode, external_system_id, max_duration_days,
 request_timeout_days, require_resolvable_approver, updated_by, updated_at)
VALUES (@scopeKind, @scopeRef, @mode, @externalSystemId, @maxDurationDays,
        @requestTimeoutDays, @requireResolvableApprover, @updatedBy, @updatedAt)
ON CONFLICT (scope_kind, scope_ref) DO UPDATE
SET mode = EXCLUDED.mode,
    external_system_id = EXCLUDED.external_system_id,
    max_duration_days = EXCLUDED.max_duration_days,
    request_timeout_days = EXCLUDED.request_timeout_days,
    require_resolvable_approver = EXCLUDED.require_resolvable_approver,
    updated_by = EXCLUDED.updated_by,
    updated_at = EXCLUDED.updated_at,
    row_version = CONSENT_WORKFLOW_ROUTES.row_version + 1";

    // HOLDLOCK keeps the key range of a missing route locked until commit, so a concurrent create waits and then updates.
    private const string UpdateWorkflowRouteSsSql = @"UPDATE dbo.CONSENT_WORKFLOW_ROUTES WITH (UPDLOCK, HOLDLOCK)
SET mode = @mode,
    external_system_id = @externalSystemId,
    max_duration_days = @maxDurationDays,
    request_timeout_days = @requestTimeoutDays,
    require_resolvable_approver = @requireResolvableApprover,
    updated_by = @updatedBy,
    updated_at = @updatedAt,
    row_version = row_version + 1
WHERE scope_kind = @scopeKind AND scope_ref = @scopeRef";

    private const string InsertWorkflowRouteSsSql = @"INSERT INTO dbo.CONSENT_WORKFLOW_ROUTES
(scope_kind, scope_ref, mode, external_system_id, max_duration_days,
 request_timeout_days, require_resolvable_approver, updated_by, updated_at)
VALUES (@scopeKind, @scopeRef, @mode, @externalSystemId, @maxDurationDays,
        @requestTimeoutDays, @requireResolvableApprover, @updatedBy, @updatedAt)";

    private const string DeleteWorkflowRouteSql = @"DELETE FROM CONSENT_WORKFLOW_ROUTES
WHERE scope_kind = @scopeKind AND scope_ref = @scopeRef";

    private const string LockExternalSystemRolePgSql = "SELECT system_role FROM EXTERNAL_WORKFLOW_SYSTEMS WHERE id = @id FOR UPDATE";
    private const string LockExternalSystemRoleSsSql = "SELECT system_role FROM dbo.EXTERNAL_WORKFLOW_SYSTEMS WITH (UPDLOCK, ROWLOCK, HOLDLOCK) WHERE id = @id";

    private const string LockActiveWorkflowTargetPgSql = "SELECT enabled, system_role FROM EXTERNAL_WORKFLOW_SYSTEMS WHERE id = @id FOR UPDATE";
    private const string LockActiveWorkflowTargetSsSql = "SELECT enabled, system_role FROM dbo.EXTERNAL_WORKFLOW_SYSTEMS WITH (UPDLOCK, ROWLOCK) WHERE id = @id";

    private const string UpsertExternalSystemPgSql = @"INSERT INTO EXTERNAL_WORKFLOW_SYSTEMS
(id, name, client_id, webhook_url, webhook_secret_protected, enabled, created_by, created_at, disabled_at, system_role)
VALUES (@id, @name, @clientId, @webhookUrl, @secret, @enabled, @createdBy, @createdAt, @disabledAt, @systemRole)
ON CONFLICT (id) DO UPDATE
SET name = EXCLUDED.name,
    client_id = EXCLUDED.client_id,
    webhook_url = EXCLUDED.webhook_url,
    webhook_secret_protected = EXCLUDED.webhook_secret_protected,
    enabled = EXCLUDED.enabled,
    disabled_at = EXCLUDED.disabled_at,
    system_role = EXCLUDED.system_role,
    row_version = EXTERNAL_WORKFLOW_SYSTEMS.row_version + 1";

    private const string UpdateExternalSystemSsSql = @"UPDATE dbo.EXTERNAL_WORKFLOW_SYSTEMS
SET name = @name,
    client_id = @clientId,
    webhook_url = @webhookUrl,
    webhook_secret_protected = @secret,
    enabled = @enabled,
    disabled_at = @disabledAt,
    system_role = @systemRole,
    row_version = row_version + 1
WHERE id = @id";

    private const string InsertExternalSystemSsSql = @"INSERT INTO dbo.EXTERNAL_WORKFLOW_SYSTEMS
(id, name, client_id, webhook_url, webhook_secret_protected, enabled, created_by, created_at, disabled_at, system_role)
VALUES (@id, @name, @clientId, @webhookUrl, @secret, @enabled, @createdBy, @createdAt, @disabledAt, @systemRole)";

    private const string DisableExternalSystemSql = @"UPDATE EXTERNAL_WORKFLOW_SYSTEMS
SET enabled = @enabled, disabled_at = COALESCE(disabled_at, @disabledAt), row_version = row_version + 1
WHERE id = @id";

    // A route never names a system that cannot act: disabling the system turns its routes into internal ones.
    private const string RerouteRoutesOfSystemToInternalSql = @"UPDATE CONSENT_WORKFLOW_ROUTES
SET mode = @mode, external_system_id = NULL, updated_by = @updatedBy, updated_at = @updatedAt, row_version = row_version + 1
WHERE external_system_id = @id";

    private const string UpdateReroutedRequestSql = @"UPDATE CONSENT_REQUESTS
SET workflow_mode = @targetMode,
    external_system_id = @targetSystemId,
    status = @newStatus,
    version = version + 1,
    updated_at = @now
WHERE id = @id AND status = @expectedStatus AND version = @expectedVersion";

    private const string CountObserverReferencesSql = @"SELECT
    (SELECT COUNT(*) FROM CONSENT_WORKFLOW_ROUTES WHERE external_system_id = @id)
  + (SELECT COUNT(*) FROM CONSENT_REQUESTS WHERE external_system_id = @id
       AND status IN ('PENDING', 'PENDING_SECOND_APPROVAL', 'PENDING_EXTERNAL_APPROVAL'))";

    public async Task<ConsentWorkflowTableInputs> GetRoutingInputsForTableAsync(
        TableIdentifier table,
        CancellationToken ct = default)
    {
        var routes = await ListWorkflowRoutesAsync(ct).ConfigureAwait(false);
        return new ConsentWorkflowTableInputs(routes);
    }

    public async Task<IReadOnlyList<ConsentWorkflowRoute>> ListWorkflowRoutesAsync(
        CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, GovernanceRepository.ConsentSql.SelectWorkflowRoutesSql);

        var routes = new List<ConsentWorkflowRoute>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            routes.Add(ReadWorkflowRouteRow(reader));
        }

        return routes;
    }

    public async Task<ConsentWorkflowRoute?> GetWorkflowRouteAsync(
        WorkflowRouteScopeKind scopeKind,
        string scopeRef,
        string? actorSid = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scopeRef);

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, SelectWorkflowRouteSql);
        cmd.AddBound("@scopeKind", scopeKind.ToSqlString());
        cmd.AddBound("@scopeRef", scopeRef);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false)
            ? ReadWorkflowRouteRow(reader)
            : null;
    }

    public async Task<ConsentWorkflowRoute> UpsertWorkflowRouteAsync(
        ConsentWorkflowRoute route,
        long? expectedRowVersion,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(route);
        var isPg = _session.Dialect.Select(true, false);

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            if (route.Mode == ConsentWorkflowMode.External && route.ExternalSystemId is { } targetSystemId)
            {
                await EnsureActiveWorkflowTargetAsync(conn, tx, targetSystemId, ct).ConfigureAwait(false);
            }

            if (isPg)
            {
                await using var cmd = conn.CreateGovernanceCommand(tx, UpsertWorkflowRoutePgSql);
                BindWorkflowRouteParameters(cmd, route);
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
            else
            {
                await using var updateCmd = conn.CreateGovernanceCommand(tx, UpdateWorkflowRouteSsSql);
                BindWorkflowRouteParameters(updateCmd, route);
                var updated = await updateCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                if (updated == 0)
                {
                    await using var insertCmd = conn.CreateGovernanceCommand(tx, InsertWorkflowRouteSsSql);
                    BindWorkflowRouteParameters(insertCmd, route);
                    await insertCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }
            }

            var storedRouteVersion = await ReadStoredRowVersionAsync(
                conn, tx,
                "SELECT row_version FROM CONSENT_WORKFLOW_ROUTES WHERE scope_kind = @scopeKind AND scope_ref = @scopeRef",
                ct,
                ("@scopeKind", route.ScopeKind.ToSqlString()), ("@scopeRef", route.ScopeRef)).ConfigureAwait(false);
            GovernanceClassificationRepository.EnsureVersionAdvancedFrom(expectedRowVersion, storedRouteVersion);

            await _session.EnlistAuditEventAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.ConsentWorkflowConfigChanged,
                ActorSid = new Sid(route.UpdatedBy),
                TargetTable = $"{route.ScopeKind.ToSqlString()}:{route.ScopeRef}",
                Decision = route.Mode.ToSqlString(),
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = JsonSerializer.Serialize(new
                {
                    scopeKind = route.ScopeKind.ToSqlString(),
                    scopeRef = route.ScopeRef,
                    mode = route.Mode.ToSqlString(),
                    externalSystemId = route.ExternalSystemId,
                    maxDurationDays = route.MaxDurationDays,
                    requestTimeoutDays = route.RequestTimeoutDays
                })
            }, tx, ct).ConfigureAwait(false);

            await _session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return route with { RowVersion = storedRouteVersion ?? 0 };
        }
        catch
        {
            await _session.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<bool> DeleteWorkflowRouteAsync(
        WorkflowRouteScopeKind scopeKind,
        string scopeRef,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scopeRef);

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            await using var cmd = conn.CreateGovernanceCommand(tx, DeleteWorkflowRouteSql);
            cmd.AddBound("@scopeKind", scopeKind.ToSqlString());
            cmd.AddBound("@scopeRef", scopeRef);
            var deleted = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) > 0;
            if (deleted)
            {
                await _session.EnlistAuditEventAsync(new AuditLogEntry
                {
                    EventType = AuditEventTypes.ConsentWorkflowConfigChanged,
                    ActorSid = new Sid(string.IsNullOrWhiteSpace(actorSid) ? "SYSTEM" : actorSid),
                    TargetTable = $"{scopeKind.ToSqlString()}:{scopeRef}",
                    Decision = "DELETED",
                    TraceId = Guid.NewGuid().ToString("N"),
                    DetailsJson = JsonSerializer.Serialize(new
                    {
                        action = "ROUTE_DELETED",
                        scopeKind = scopeKind.ToSqlString(),
                        scopeRef
                    })
                }, tx, ct).ConfigureAwait(false);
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

    public async Task<ExternalWorkflowSystem> UpsertExternalWorkflowSystemAsync(
        ExternalWorkflowSystem system,
        long? expectedRowVersion,
        string? actorSid = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(system);
        var isPg = _session.Dialect.Select(true, false);

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            // The row lock serialises a role change against route upserts and reroutes that lock the same row.
            string? storedRole = null;
            await using (var roleCheck = conn.CreateGovernanceCommand(tx, _session.Dialect.Select(LockExternalSystemRolePgSql, LockExternalSystemRoleSsSql)))
            {
                roleCheck.AddBound("@id", system.Id.ToString("D"));
                await using var reader = await roleCheck.ExecuteReaderAsync(ct).ConfigureAwait(false);
                if (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    storedRole = reader.IsDBNull(0) ? null : reader.GetString(0);
                }
            }

            if (system.Role == ExternalWorkflowSystemRole.Observer)
            {
                await EnsureObserverRoleIsFreeAsync(conn, tx, system, ct).ConfigureAwait(false);
            }
            else if (storedRole is not null && ExternalWorkflowSystemRoleMapping.FromSqlString(storedRole) != ExternalWorkflowSystemRole.Workflow)
            {
                // A system that stops being an observer loses the full event feed: the feed of a workflow system is the set of its
                // delivery rows, so the rows fanned out while it was an observer are dropped with the role.
                await using var dropDeliveries = conn.CreateGovernanceCommand(tx, "DELETE FROM CONSENT_EVENT_DELIVERIES WHERE external_system_id = @id");
                dropDeliveries.AddBound("@id", system.Id.ToString("D"));
                await dropDeliveries.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            if (isPg)
            {
                await using var cmd = conn.CreateGovernanceCommand(tx, UpsertExternalSystemPgSql);
                BindExternalSystemParameters(cmd, system);
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
            else
            {
                await using var updateCmd = conn.CreateGovernanceCommand(tx, UpdateExternalSystemSsSql);
                BindExternalSystemParameters(updateCmd, system);
                var updated = await updateCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                if (updated == 0)
                {
                    await using var insertCmd = conn.CreateGovernanceCommand(tx, InsertExternalSystemSsSql);
                    BindExternalSystemParameters(insertCmd, system);
                    await insertCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                }
            }

            if (!system.Enabled)
            {
                await SwitchRoutesOfSystemToInternalAsync(conn, tx, system.Id, system.CreatedBy, TimeProvider.System.GetUtcNow(), ct).ConfigureAwait(false);
            }

            var storedSystemVersion = await ReadStoredRowVersionAsync(
                conn, tx, "SELECT row_version FROM EXTERNAL_WORKFLOW_SYSTEMS WHERE id = @id", ct,
                ("@id", system.Id.ToString("D"))).ConfigureAwait(false);
            GovernanceClassificationRepository.EnsureVersionAdvancedFrom(expectedRowVersion, storedSystemVersion);

            await _session.EnlistAuditEventAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.ConsentWorkflowConfigChanged,
                ActorSid = new Sid(string.IsNullOrWhiteSpace(actorSid) ? system.CreatedBy : actorSid),
                TargetTable = $"EXTERNAL_SYSTEM:{system.Id}",
                Decision = system.Enabled ? "ENABLED" : "DISABLED",
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = JsonSerializer.Serialize(new
                {
                    systemId = system.Id,
                    name = system.Name,
                    clientId = system.ClientId,
                    enabled = system.Enabled,
                    role = system.Role.ToSqlString()
                })
            }, tx, ct).ConfigureAwait(false);

            await _session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return system with { RowVersion = storedSystemVersion ?? 0 };
        }
        catch
        {
            await _session.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    private static async Task SwitchRoutesOfSystemToInternalAsync(
        DbConnection conn, DbTransaction tx, Guid systemId, string actorSid, DateTimeOffset at, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, RerouteRoutesOfSystemToInternalSql);
        cmd.AddBound("@mode", ConsentWorkflowMode.Internal.ToSqlString());
        cmd.AddBound("@updatedBy", actorSid);
        cmd.AddBound("@updatedAt", at.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@id", systemId.ToString("D"));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<(ExternalWorkflowSystem? System, ConsentRerouteResult RerouteResult)> DisableExternalWorkflowSystemAsync(
        Guid systemId,
        string actorSid,
        DateTimeOffset disabledAt,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actorSid);

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            ExternalWorkflowSystem? system = null;
            // The system row is held with an update lock that still lets the event appends of deciders read it (SQL Server
            // UPDLOCK is compatible with their shared locks); it is written only after the reroute, so the order here is request
            // rows, consent event lock, system row, as in a decision (request row, event lock, system row read by the append).
            var lockSql = _session.Dialect.Select(GovernanceRepository.ConsentSql.LockExternalWorkflowSystemByIdPgSql, GovernanceRepository.ConsentSql.LockExternalWorkflowSystemByIdSsSql);
            await using (var selectCmd = conn.CreateGovernanceCommand(tx, lockSql))
            {
                selectCmd.AddBound("@id", systemId.ToString("D"));
                await using var reader = await selectCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
                if (await reader.ReadAsync(ct).ConfigureAwait(false))
                {
                    system = ReadExternalWorkflowSystemRow(reader);
                }
            }

            if (system is null)
            {
                await _session.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                return (null, new ConsentRerouteResult(0, 0, []));
            }

            var reroute = await RerouteOpenRequestsInTransactionAsync(
                conn,
                tx,
                fromSystemId: systemId,
                fromMode: null,
                targetMode: ConsentWorkflowMode.Internal,
                targetSystemId: null,
                actorSid: actorSid,
                occurredAt: disabledAt,
                requestIds: null,
                rejectInternalWithStep: false,
                ct: ct,
                disablingSystemId: systemId).ConfigureAwait(false);

            await SwitchRoutesOfSystemToInternalAsync(conn, tx, systemId, actorSid, disabledAt, ct).ConfigureAwait(false);

            await using (var disableCmd = conn.CreateGovernanceCommand(tx, DisableExternalSystemSql))
            {
                disableCmd.AddBound("@enabled", false, DbType.Boolean);
                disableCmd.AddBound("@disabledAt", disabledAt.ToUniversalTime(), DbType.DateTimeOffset);
                disableCmd.AddBound("@id", systemId.ToString("D"));
                await disableCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await _session.EnlistAuditEventAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.ConsentWorkflowConfigChanged,
                ActorSid = new Sid(actorSid),
                TargetTable = $"EXTERNAL_SYSTEM:{systemId}",
                Decision = "DISABLED",
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = JsonSerializer.Serialize(new
                {
                    action = "SYSTEM_DISABLED",
                    systemId,
                    reroutedCount = reroute.ReroutedCount
                })
            }, tx, ct).ConfigureAwait(false);

            await _session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            var updatedSystem = system with { Enabled = false, DisabledAt = system.DisabledAt ?? disabledAt };
            return (updatedSystem, reroute);
        }
        catch
        {
            await _session.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    public async Task<ConsentRerouteResult> RerouteOpenRequestsAsync(
        Guid? fromSystemId,
        ConsentWorkflowMode? fromMode,
        ConsentWorkflowMode targetMode,
        Guid? targetSystemId,
        string actorSid,
        DateTimeOffset occurredAt,
        IReadOnlyList<Guid>? requestIds = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actorSid);

        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var result = await RerouteOpenRequestsInTransactionAsync(
                conn,
                tx,
                fromSystemId,
                fromMode,
                targetMode,
                targetSystemId,
                actorSid,
                occurredAt,
                requestIds,
                rejectInternalWithStep: true,
                ct).ConfigureAwait(false);

            await _session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return result;
        }
        catch
        {
            await _session.RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<ConsentRerouteResult> RerouteOpenRequestsInTransactionAsync(
        DbConnection conn,
        DbTransaction tx,
        Guid? fromSystemId,
        ConsentWorkflowMode? fromMode,
        ConsentWorkflowMode targetMode,
        Guid? targetSystemId,
        string actorSid,
        DateTimeOffset occurredAt,
        IReadOnlyList<Guid>? requestIds,
        bool rejectInternalWithStep,
        CancellationToken ct,
        Guid? disablingSystemId = null)
    {
        if (targetMode == ConsentWorkflowMode.External && targetSystemId is { } externalTargetId)
        {
            await EnsureActiveWorkflowTargetAsync(conn, tx, externalTargetId, ct).ConfigureAwait(false);
        }

        var filterSet = requestIds is { Count: > 0 } ? requestIds.ToHashSet() : null;
        var candidates = new List<(Guid RequestId, TableIdentifier Table, string Status, int Version, ConsentWorkflowMode CurrentMode, Guid? CurrentSystemId)>();

        var selectSql = @"SELECT r.id, t.source_name, t.schema_name, t.table_name, r.status, r.version, r.workflow_mode, r.external_system_id
FROM CONSENT_REQUESTS r
LEFT JOIN TABLES t ON r.table_id = t.id
WHERE r.status IN ('PENDING', 'PENDING_SECOND_APPROVAL', 'PENDING_EXTERNAL_APPROVAL')";
        if (fromSystemId.HasValue)
        {
            selectSql += " AND r.external_system_id = @fromSystemId";
        }
        if (fromMode.HasValue)
        {
            selectSql += " AND r.workflow_mode = @fromMode";
        }

        await using (var selectCmd = conn.CreateGovernanceCommand(tx, selectSql))
        {
            if (fromSystemId.HasValue)
            {
                selectCmd.AddBound("@fromSystemId", fromSystemId.Value.ToString("D"));
            }
            if (fromMode.HasValue)
            {
                selectCmd.AddBound("@fromMode", fromMode.Value.ToSqlString());
            }

            await using var reader = await selectCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var reqId = Guid.Parse(reader.GetString(0));
                if (filterSet is not null && !filterSet.Contains(reqId))
                {
                    continue;
                }

                candidates.Add((
                    reqId,
                    reader.IsDBNull(1) ? default : new TableIdentifier(reader.GetString(1), reader.GetString(2), reader.GetString(3)),
                    reader.GetString(4),
                    Convert.ToInt32(reader.GetValue(5), CultureInfo.InvariantCulture),
                    ConsentWorkflowSql.RequireWorkflowMode(reader.GetString(6), "CONSENT_REQUESTS.workflow_mode"),
                    ConsentWorkflowSql.ReadOptionalGuid(reader, 7)));
            }
        }

        if (rejectInternalWithStep)
        {
            foreach (var candidate in candidates)
            {
                if (candidate.CurrentMode != ConsentWorkflowMode.Internal)
                {
                    continue;
                }

                bool hasRecordedStep = string.Equals(candidate.Status, "PENDING_SECOND_APPROVAL", StringComparison.OrdinalIgnoreCase);
                if (!hasRecordedStep)
                {
                    await using var stepCmd = conn.CreateGovernanceCommand(tx, "SELECT COUNT(*) FROM APPROVAL_STEPS WHERE consent_request_id = @reqId");
                    stepCmd.AddBound("@reqId", candidate.RequestId.ToString("D"));
                    hasRecordedStep = Convert.ToInt64(await stepCmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture) > 0;
                }

                if (hasRecordedStep)
                {
                    throw new ConsentDecisionException(
                        ConsentDecisionErrorCodes.RerouteNotAllowed,
                        $"Consent request '{candidate.RequestId}' already has a recorded internal approval step and cannot be rerouted.",
                        statusCode: 409);
                }
            }
        }

        var reroutedIds = new List<Guid>(candidates.Count);
        var rerouted = new List<(Guid RequestId, TableIdentifier Table, string Status, int Version, ConsentWorkflowMode CurrentMode, Guid? CurrentSystemId)>(candidates.Count);
        var newStatus = targetMode == ConsentWorkflowMode.External ? "PENDING_EXTERNAL_APPROVAL" : "PENDING";
        var effectiveSystemId = targetMode == ConsentWorkflowMode.External ? targetSystemId : null;

        foreach (var candidate in candidates)
        {
            await using (var updateCmd = conn.CreateGovernanceCommand(tx, UpdateReroutedRequestSql))
            {
                updateCmd.AddBound("@targetMode", targetMode.ToSqlString());
                updateCmd.AddBound("@targetSystemId", (object?)effectiveSystemId?.ToString("D") ?? DBNull.Value);
                updateCmd.AddBound("@newStatus", newStatus);
                updateCmd.AddBound("@now", occurredAt.ToUniversalTime(), DbType.DateTimeOffset);
                updateCmd.AddBound("@id", candidate.RequestId.ToString("D"));
                updateCmd.AddBound("@expectedStatus", candidate.Status);
                updateCmd.AddBound("@expectedVersion", candidate.Version, DbType.Int32);
                if (await updateCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 0)
                {
                    continue;
                }
            }

            reroutedIds.Add(candidate.RequestId);
            rerouted.Add(candidate);

            await _session.EnlistAuditEventAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.ConsentRequestRerouted,
                ActorSid = new Sid(actorSid),
                TargetTable = candidate.Table.ToString(),
                Decision = targetMode.ToSqlString(),
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = JsonSerializer.Serialize(new
                {
                    requestId = candidate.RequestId,
                    fromMode = candidate.CurrentMode.ToSqlString(),
                    fromSystemId = candidate.CurrentSystemId,
                    targetMode = targetMode.ToSqlString(),
                    targetSystemId = effectiveSystemId
                })
            }, tx, ct).ConfigureAwait(false);
        }

        // The events follow all row updates: the consent event lock is the last lock before the commit, as in a decision (request
        // row, then the event lock), so a reroute never holds the event lock while it waits for a request row a decider holds.
        foreach (var candidate in rerouted)
        {
            var payload = new ConsentThinEventPayload(
                candidate.RequestId,
                null,
                candidate.Table.ToString(),
                newStatus,
                candidate.Version + 1,
                targetMode.ToSqlString(),
                occurredAt,
                new ConsentEventLinks($"{ApiRoutes.Consents}/requests/{candidate.RequestId}", ApiRoutes.Consents + "/events"));
            await _session.AppendConsentEventInTransactionAsync(
                conn,
                tx,
                new ConsentEventWrite(
                    Guid.NewGuid(),
                    ConsentEventTypes.RequestUpdated,
                    candidate.RequestId.ToString("D"),
                    ConsentEventPayloads.Serialize(payload),
                    occurredAt,
                    // a system disabled in this transaction gets no delivery of the events that take its requests away
                    effectiveSystemId ?? (candidate.CurrentSystemId == disablingSystemId ? null : candidate.CurrentSystemId)),
                ct).ConfigureAwait(false);
        }

        return new ConsentRerouteResult(reroutedIds.Count, 0, reroutedIds);
    }

    /// <summary>Reads the <c>row_version</c> of one row inside the write transaction; null when the row does not exist.</summary>
    private static async Task<long?> ReadStoredRowVersionAsync(
        DbConnection conn, DbTransaction tx, string sql, CancellationToken ct, params (string Name, string Value)[] parameters)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, sql);
        foreach (var (name, bound) in parameters)
        {
            cmd.AddBound(name, bound);
        }

        var stored = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return stored is null or DBNull ? null : Convert.ToInt64(stored, CultureInfo.InvariantCulture);
    }

    private static ConsentWorkflowRoute ReadWorkflowRouteRow(DbDataReader reader) =>
        new(
            ConsentWorkflowSqlMapping.TryParseRouteScopeKind(reader.GetString(0), out var scopeKind)
                ? scopeKind
                : throw new Autheris.Domain.Exceptions.StoredValueIntegrityException("CONSENT_WORKFLOW_ROUTES.scope_kind"),
            reader.GetString(1),
            ConsentWorkflowSql.RequireWorkflowMode(reader.GetString(2), "CONSENT_WORKFLOW_ROUTES.mode"),
            ConsentWorkflowSql.ReadOptionalGuid(reader, 3),
            Convert.ToInt32(reader.GetValue(4), CultureInfo.InvariantCulture),
            Convert.ToInt32(reader.GetValue(5), CultureInfo.InvariantCulture),
            Convert.ToInt32(reader.GetValue(6), CultureInfo.InvariantCulture) == 1,
            reader.GetString(7),
            ConsentWorkflowSql.ReadOptionalTimestamp(reader, 8) ?? DateTimeOffset.UnixEpoch)
        {
            RowVersion = GovernanceConsentWorkflowConfigRepository.ReadRowVersion(reader, 9)
        };

    private static ExternalWorkflowSystem ReadExternalWorkflowSystemRow(DbDataReader reader) =>
        new(
            Guid.Parse(reader.GetString(0)),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetString(4),
            Convert.ToInt32(reader.GetValue(5), CultureInfo.InvariantCulture) == 1,
            reader.GetString(6),
            ConsentWorkflowSql.ReadOptionalTimestamp(reader, 7) ?? DateTimeOffset.UnixEpoch,
            ConsentWorkflowSql.ReadOptionalTimestamp(reader, 8),
            ExternalWorkflowSystemRoleMapping.FromSqlString(reader.IsDBNull(9) ? null : reader.GetString(9)))
        {
            RowVersion = GovernanceConsentWorkflowConfigRepository.ReadRowVersion(reader, 10)
        };

    private static void BindWorkflowRouteParameters(DbCommand cmd, ConsentWorkflowRoute route)
    {
        cmd.AddBound("@scopeKind", route.ScopeKind.ToSqlString());
        cmd.AddBound("@scopeRef", route.ScopeRef);
        cmd.AddBound("@mode", route.Mode.ToSqlString());
        cmd.AddBound("@externalSystemId", (object?)route.ExternalSystemId?.ToString("D") ?? DBNull.Value);
        cmd.AddBound("@maxDurationDays", route.MaxDurationDays, DbType.Int32);
        cmd.AddBound("@requestTimeoutDays", route.RequestTimeoutDays, DbType.Int32);
        cmd.AddBound("@requireResolvableApprover", route.RequireResolvableApprover, DbType.Boolean);
        cmd.AddBound("@updatedBy", route.UpdatedBy);
        cmd.AddBound("@updatedAt", route.UpdatedAt.ToUniversalTime(), DbType.DateTimeOffset);
    }

    /// <summary>
    /// Issue #1161: an observer is never a route target and never the system of a pending request. Saving a system as an
    /// observer is refused while a route or a pending request references it, inside the upsert transaction.
    /// </summary>
    private static async Task EnsureObserverRoleIsFreeAsync(DbConnection conn, DbTransaction tx, ExternalWorkflowSystem system, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, CountObserverReferencesSql);
        cmd.AddBound("@id", system.Id.ToString("D"));
        var references = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
        if (references > 0)
        {
            throw new ConsentDecisionException(
                ConsentDecisionErrorCodes.ExternalSystemRoleConflict,
                "The external workflow system is referenced by a route or a pending request and cannot become an observer.",
                409);
        }
    }

    /// <summary>
    /// Issue #1161: a route or a reroute may only target an enabled workflow system. The check locks the system row inside the
    /// caller's transaction, so a concurrent role change to observer either waits for this transaction or is seen here.
    /// </summary>
    private async Task EnsureActiveWorkflowTargetAsync(DbConnection conn, DbTransaction tx, Guid systemId, CancellationToken ct)
    {
        var sql = _session.Dialect.Select(LockActiveWorkflowTargetPgSql, LockActiveWorkflowTargetSsSql);
        await using var cmd = conn.CreateGovernanceCommand(tx, sql);
        cmd.AddBound("@id", systemId.ToString("D"));

        var isActiveWorkflow = false;
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            if (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var enabled = Convert.ToInt32(reader.GetValue(0), CultureInfo.InvariantCulture) == 1;
                var role = ExternalWorkflowSystemRoleMapping.FromSqlString(reader.IsDBNull(1) ? null : reader.GetString(1));
                isActiveWorkflow = enabled && role == ExternalWorkflowSystemRole.Workflow;
            }
        }

        if (!isActiveWorkflow)
        {
            throw new ConsentDecisionException(
                ConsentDecisionErrorCodes.ExternalSystemRoleConflict,
                "The target external workflow system is missing, disabled, or not a workflow system.",
                409);
        }
    }

    private static void BindExternalSystemParameters(DbCommand cmd, ExternalWorkflowSystem system)
    {
        cmd.AddBound("@id", system.Id.ToString("D"));
        cmd.AddBound("@name", system.Name);
        cmd.AddBound("@clientId", system.ClientId);
        cmd.AddBound("@webhookUrl", system.WebhookUrl);
        cmd.AddBound("@secret", system.WebhookSecretProtected);
        cmd.AddBound("@enabled", system.Enabled, DbType.Boolean);
        cmd.AddBound("@createdBy", system.CreatedBy);
        cmd.AddBound("@createdAt", system.CreatedAt.ToUniversalTime(), DbType.DateTimeOffset);
        cmd.AddBound("@disabledAt", system.DisabledAt.HasValue ? system.DisabledAt.Value.ToUniversalTime() : DBNull.Value, DbType.DateTimeOffset);
        cmd.AddBound("@systemRole", system.Role.ToSqlString());
    }
}
