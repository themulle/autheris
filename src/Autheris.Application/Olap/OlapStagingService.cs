namespace Autheris.Application.Olap;

using Autheris.Application.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Federation;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;

/// <summary>
/// Default <see cref="IOlapStagingService"/>. Audit failures reject the request (fail closed, 503).
/// Request flow: the SQL text is validated first (DuckDB parser), then every requested table is resolved and
/// authorized (no source is touched), the request is classified, a cross-source request passes the federation gate and the SQL
/// guardrails, and only then are admission, the governed reads, the required audits and the query executed.
/// </summary>
public sealed class OlapStagingService(
    IDuckDbOlapEngine olapEngine,
    ITableMetadataRepository metadataRepository,
    IAutherisConnectorRegistry connectorRegistry,
    ICrossDomainAccessResolver accessResolver,
    IColumnMaskingProvider maskingProvider,
    IOptions<GatewayOptions> gatewayOptions,
    IAuditWriter auditWriter,
    ILogger<OlapStagingService> logger,
    IFederationGate federationGate,
    ISqlEngine sqlEngine,
    IOlapRequestLimiter requestLimiter,
    Autheris.Application.DataSources.IDataSourceTransportGate? transportGate = null,
    Autheris.Application.Security.IHitLStepUpEnforcer? hitlStepUpEnforcer = null,
    Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? scopeGuard = null,
    Autheris.Application.Common.Quota.IQueryCostQuota? costQuota = null,
    IClientIpResolver? clientIpResolver = null) : IOlapStagingService
{
    private readonly Autheris.Application.Common.Quota.IScopeQueryExecutionGuard _scopeGuard = scopeGuard ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;

    // Issue #447 no gate means deny, never pass-through.
    private readonly Autheris.Application.DataSources.IDataSourceTransportGate _transportGate = transportGate ?? Autheris.Application.DataSources.TransportGateFallback.Current;

    // Throttle for capacity-refusal audit records: one per tenant per minute (a refusal flood must not flood the audit store).
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> LastCapacityAudit = new(StringComparer.OrdinalIgnoreCase);

    // Same token guards as the SQL federation path; comments, escape strings and non-ASCII identifiers are not accepted.
    private static readonly SqlTokenSecurityOptions AnalysisTokenOptions = new()
    {
        RejectComments = true,
        RejectBackslashInStrings = true,
        RejectEscapedStringLiterals = true,
        RejectNonAsciiIdentifiers = true,
        RejectDotsInQuotedIdentifiers = true,
        RejectTimeTravelQueries = true
    };

    private sealed record ResolvedTable(string RequestedName, TableMetadata Meta, TableAccessDecision Decision, IAutherisConnector Connector);

    private sealed record Denial(OlapStagingOutcome Outcome);

    public async Task<OlapStagingOutcome> ExecuteAsync(
        ClaimsPrincipal user,
        SecurityPrincipalContext caller,
        OlapQueryCommand command,
        bool isDevelopment,
        string traceId,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(command);

        var options = gatewayOptions.Value.DuckDbOlap ?? new DuckDbOlapOptions();
        if (caller.ResolvedTenant is not { } resolvedTenant || string.IsNullOrWhiteSpace(resolvedTenant.Value))
        {
            return new OlapStagingOutcome(403, "Forbidden: Missing tenant identity.");
        }

        // The per-scope limits (concurrency, duration, result rows) bound the whole request like every other read path.
        try
        {
            return await _scopeGuard.RunAsync(
                user,
                apiKey: null,
                Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.ResolveClientIp(clientIpResolver),
                (lease, scopedCt) => ExecuteScopedAsync(user, caller, command, isDevelopment, traceId, options, lease, scopedCt, ct),
                ct).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.ScopeConcurrencyExceededException ex)
        {
            logger.LogWarning("OLAP request refused: scope concurrency limit reached.");
            return new OlapStagingOutcome(429, "Too many concurrent queries are active for this client scope.", ErrorCode: "SCOPE_CONCURRENCY_EXCEEDED", RetryAfterSeconds: ex.RetryAfterSeconds);
        }
        catch (TimeoutException)
        {
            logger.LogWarning("OLAP request exceeded the scope duration limit.");
            return new OlapStagingOutcome(504, "The analytical request timed out.", ErrorCode: "OLAP_TIMEOUT");
        }
    }

    private async Task<OlapStagingOutcome> ExecuteScopedAsync(
        ClaimsPrincipal user,
        SecurityPrincipalContext caller,
        OlapQueryCommand command,
        bool isDevelopment,
        string traceId,
        DuckDbOlapOptions options,
        Autheris.Application.Common.Quota.ScopeExecutionLease lease,
        CancellationToken scopedCt,
        CancellationToken ct)
    {
        // BC-OLAP-09b: the request timeout starts before authorization and covers the source reads and the query.
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(scopedCt);
        if (options.QueryTimeoutSeconds > 0)
        {
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(options.QueryTimeoutSeconds));
        }

        var cost = new OlapCost(EffectiveLimit(command, options, lease));
        OlapStagingOutcome? outcome = null;
        try
        {
            outcome = await RunAsync(user, caller, command, isDevelopment, traceId, options, cost, timeoutCts.Token, ct).ConfigureAwait(false);
            return outcome;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            logger.LogWarning("OLAP request timed out.");
            return new OlapStagingOutcome(504, "The analytical request timed out.", ErrorCode: "OLAP_TIMEOUT");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            // BC-OLAP-12: nothing escapes ExecuteAsync; the mapping never exposes exception text outside Development.
            return MapException(ex, isDevelopment);
        }
        finally
        {
            // The reservation taken before staging is settled exactly once: with the delivered rows (failure fee when there is no
            // result) once the request took its staging slot, refunded when it was refused before any source was read.
            if (cost.Ran)
            {
                await Autheris.Application.Sql.Cost.ClientSqlCostMeter.SettleAsync(
                    costQuota,
                    cost.Admission,
                    outcome?.Result?.Rows.Count ?? 0,
                    System.Diagnostics.Stopwatch.GetElapsedTime(cost.StartTimestamp),
                    outcome?.Result is null,
                    gatewayOptions.Value,
                    logger).ConfigureAwait(false);
            }
            else
            {
                await Autheris.Application.Sql.Cost.ClientSqlCostMeter.RefundAsync(costQuota, cost.Admission, logger).ConfigureAwait(false);
            }
        }
    }

    /// <summary>The engine row limit: the client limit (or <c>DuckDbOlap:MaxResultRows</c>) clamped by the scope's <c>MaxResultRows</c>.</summary>
    internal static int? EffectiveLimit(OlapQueryCommand command, DuckDbOlapOptions options, Autheris.Application.Common.Quota.ScopeExecutionLease lease) =>
        lease.MaxResultRows is > 0
            ? lease.ClampRows(command.Limit is > 0 ? command.Limit.Value : options.MaxResultRows)
            : command.Limit;

    /// <summary>
    /// The cost shape of a statement as DuckDB parsed it: an unbounded scan with its joins, cross joins, set operations and recursion,
    /// so a statement the gateway analyzer cannot read pays for the same constructs as one it can.
    /// </summary>
    internal static SqlQueryMetadata CostShape(OlapSqlInspection inspection) =>
        new(SqlStatementType.Select, [], [], inspection.JoinCount, 0, false, null)
        {
            CrossJoinCount = inspection.CrossJoinCount,
            SetOperationCount = inspection.SetOperationCount,
            HasRecursiveCte = inspection.HasRecursiveCte
        };

    /// <summary>The cost state of one request: the clamped row limit and the reservation taken before staging.</summary>
    private sealed class OlapCost(int? effectiveLimit)
    {
        public int? EffectiveLimit { get; } = effectiveLimit;
        public Autheris.Application.Common.Quota.QueryCostAdmission? Admission { get; set; }
        public bool Ran { get; set; }
        public long StartTimestamp { get; set; } = System.Diagnostics.Stopwatch.GetTimestamp();
    }

    /// <summary>
    /// The client SQL pays the WebSQL statement cost from the caller's bucket before any source is read. Returns the refusal outcome
    /// (the codes and fixed texts of WebSQL), or <c>null</c> when admitted.
    /// </summary>
    private async Task<OlapStagingOutcome?> AdmitCostAsync(
        ClaimsPrincipal user, OlapQueryCommand command, OlapSqlInspection inspection, OlapCost cost, CancellationToken token)
    {
        try
        {
            // DuckDB-only SQL that the gateway analyzer cannot read is priced by the shape DuckDB's own parser found.
            cost.Admission = await Autheris.Application.Sql.Cost.ClientSqlCostMeter.EstimateAndAdmitAsync(
                costQuota, sqlEngine, user, command.Sql, gatewayOptions.Value, CostShape(inspection), token).ConfigureAwait(false);
            cost.StartTimestamp = System.Diagnostics.Stopwatch.GetTimestamp();
            return null;
        }
        catch (Exception ex) when (ex is TrinoSqlEngine.Ast.Emit.SqlCostExceededException
                                       or TrinoSqlEngine.Ast.Emit.SqlQuotaExhaustedException
                                       or TrinoSqlEngine.Ast.Emit.SqlQuotaUnavailableException)
        {
            Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped);
            logger.LogWarning("OLAP request refused by the cost gate ({Code}).", mapped.Code);
            int? retryAfter = ex switch
            {
                TrinoSqlEngine.Ast.Emit.SqlQuotaExhaustedException quota => quota.RetryAfterSeconds,
                TrinoSqlEngine.Ast.Emit.SqlQuotaUnavailableException => 5,
                _ => null
            };
            return new OlapStagingOutcome(mapped.Status, mapped.Title, ErrorCode: mapped.Code, RetryAfterSeconds: retryAfter);
        }
    }

    private OlapStagingOutcome MapException(Exception ex, bool isDev)
    {
        switch (ex)
        {
            case OlapSqlRejectedException rejected:
                logger.LogWarning("OLAP SQL rejected: {Code}", rejected.Code);
                return new OlapStagingOutcome(
                    rejected.HttpStatus,
                    rejected.Message,
                    ErrorCode: rejected.Code);
            case TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException:
                logger.LogWarning("OLAP request rejected: required filter column missing.");
                return new OlapStagingOutcome(
                    400,
                    TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.RequiredFilterColumnMissing),
                    ErrorCode: TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.RequiredFilterColumnMissing);
            case TransportNotAllowedException:
                // Issue #447: the stable code and the fixed text of every transport denial.
                logger.LogWarning("OLAP read refused: the data source does not allow this transport.");
                return new OlapStagingOutcome(403, "Access to the data source is not allowed over this transport.", ErrorCode: TransportNotAllowedException.Code);
            case HitLStepUpRequiredException stepUp:
                logger.LogInformation("OLAP read requires HitL step-up approval (TicketId={TicketId}).", stepUp.TicketId);
                return new OlapStagingOutcome(403, HitLStepUpRequiredException.FixedMessage, ErrorCode: HitLStepUpRequiredException.Code, TicketId: stepUp.TicketId);
            case GatewayForbiddenException:
                logger.Warning(ex, "OLAP read denied by the governed pipeline. ({Code})", "OLAP_ACCESS_DENIED");
                return new OlapStagingOutcome(403, "Access denied.", ErrorCode: "OLAP_ACCESS_DENIED");
            case GatewaySecurityException security when string.Equals(security.ErrorCode, "RESPONSE_TOO_LARGE", StringComparison.Ordinal):
                logger.Warning(ex, "OLAP staging byte budget exceeded. ({Code})", "OLAP_STAGING_TOO_LARGE");
                return new OlapStagingOutcome(400, "The requested tables exceed the maximum allowed staging size.", ErrorCode: "OLAP_STAGING_TOO_LARGE");
            case GatewaySecurityException:
                logger.Warning(ex, "OLAP read denied by the governed pipeline. ({Code})", "OLAP_ACCESS_DENIED");
                return new OlapStagingOutcome(403, "Access denied.", ErrorCode: "OLAP_ACCESS_DENIED");
            default:
                logger.Error(ex, "OLAP request failed. ({Code})", "OLAP_FAILED");
                return new OlapStagingOutcome(502, "The analytical request could not be completed.", ErrorCode: "OLAP_FAILED");
        }
    }

    private async Task<OlapStagingOutcome> RunAsync(
        ClaimsPrincipal user,
        SecurityPrincipalContext caller,
        OlapQueryCommand command,
        bool isDev,
        string traceId,
        DuckDbOlapOptions options,
        OlapCost cost,
        CancellationToken token,
        CancellationToken ct)
    {
        var tenantId = caller.TenantId;
        var actorSid = caller.UserSid;
        var crossOptions = gatewayOptions.Value.WebSql?.CrossSource ?? new CrossSourceOptions();

        var sqlHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(command.Sql)));
        int sqlLength = command.Sql.Length;

        // SEC D-4: every staged table and every query is audited BEFORE data is returned; an audit failure fails the request closed.
        // A denial record is required too, but a failed denial write never turns the denial into an allow.
        async Task<bool> TryAuditAsync(string eventType, string targetTable, string decision, object details)
        {
            try
            {
                await auditWriter.RecordRequiredAsync(new AuditLogEntry
                {
                    TenantId = tenantId,
                    EventType = eventType,
                    ActorSid = actorSid,
                    TargetTable = targetTable,
                    Decision = decision,
                    TraceId = traceId,
                    DetailsJson = JsonSerializer.Serialize(details)
                }, ct).ConfigureAwait(false);
                return true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.Error(ex, "OLAP audit write failed (event {EventType}).", eventType);
                return false;
            }
        }

        static OlapStagingOutcome AuditFailure() =>
            new(503, "Audit unavailable; the analytical request was rejected.");

        // BC-OLAP-11: one required audit record per denial after authorization.
        async Task<OlapStagingOutcome> DenyAsync(
            int status, string code, string message, string reason, bool crossSource, int tableCount, string targetTable, string? detail = null)
        {
            await TryAuditAsync("OLAP_DENIED", targetTable, "DENY", new
            {
                tenant = tenantId.Value,
                sid = actorSid.Value,
                reason,
                code,
                crossSource,
                tableCount,
                sqlSha256 = sqlHash,
                sqlLength,
                traceId
            }).ConfigureAwait(false);
            return new OlapStagingOutcome(status, message, isDev ? detail : null, ErrorCode: code);
        }

        // A refusal because of the concurrency cap is audited at most once per tenant and minute.
        async Task<OlapStagingOutcome> CapacityRefusalAsync(bool crossSourceRequest, int tableCount, string target)
        {
            logger.LogWarning("OLAP request refused: concurrency limit reached.");
            long now = Environment.TickCount64;
            if (LastCapacityAudit.Count > 1000)
            {
                LastCapacityAudit.Clear();
            }

            bool audit = false;
            LastCapacityAudit.AddOrUpdate(
                tenantId.Value,
                _ => { audit = true; return now; },
                (_, last) =>
                {
                    if (now - last >= 60_000)
                    {
                        audit = true;
                        return now;
                    }

                    return last;
                });
            if (audit)
            {
                return await DenyAsync(
                    429, "OLAP_CAPACITY", "OLAP capacity limit reached. Please retry later.", "CAPACITY",
                    crossSourceRequest, tableCount, target).ConfigureAwait(false);
            }

            return new OlapStagingOutcome(429, "OLAP capacity limit reached. Please retry later.", ErrorCode: "OLAP_CAPACITY");
        }

        // BC-OLAP-01 / BC-OLAP-15: the SQL text is bounded and parsed by DuckDB before any table is resolved.
        OlapSqlInspection inspection;
        try
        {
            OlapSqlInspector.EnforceTextFloor(command.Sql, options.MaxSqlLength);
            inspection = OlapSqlInspector.Inspect(command.Sql);
            OlapSqlPolicy.EnforceAll(inspection);
        }
        catch (OlapSqlRejectedException ex)
        {
            logger.LogWarning("OLAP SQL rejected before table resolution: {Code}", ex.Code);
            return new OlapStagingOutcome(ex.HttpStatus, ex.Message, ErrorCode: ex.Code);
        }

        var sources = new List<OlapTableSource>();
        var stagedCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        bool crossSource = false;
        long totalStagedBytes = 0;
        IDisposable? lease = null;

        try
        {
            if (command.TableNames != null && command.TableNames.Count > 0)
            {
                int maxTableCount = options.MaxTableCount;
                var requested = command.TableNames
                    .Where(t => !string.IsNullOrWhiteSpace(t))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                if (requested.Count > maxTableCount)
                {
                    logger.LogWarning("OLAP request exceeded maximum table count: {Count} > {Max}", requested.Count, maxTableCount);
                    return new OlapStagingOutcome(400, $"OLAP request exceeds maximum allowed distinct table count of {maxTableCount}.");
                }

                // Phase A: resolve and authorize EVERY table before the first denial is returned and before any source is read.
                // The denial of the first failing table (request order) is returned with today's text.
                var resolved = new List<ResolvedTable>(requested.Count);
                Denial? firstDenial = null;
                var bareCache = new Dictionary<string, TableMetadata?>(StringComparer.OrdinalIgnoreCase);
                foreach (var rawName in requested)
                {
                    var (table, denial) = await ResolveAsync(
                        user, tenantId, rawName, isDev, bareCache, token).ConfigureAwait(false);

                    if (denial != null)
                    {
                        firstDenial ??= denial;
                    }
                    else if (table != null)
                    {
                        resolved.Add(table);
                    }
                }

                if (firstDenial != null)
                {
                    return firstDenial.Outcome;
                }

                // BC-OLAP-05: the resolved identity, not the request spelling, is what is counted and staged.
                var distinct = new List<ResolvedTable>(resolved.Count);
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var table in resolved)
                {
                    if (seen.Add(table.Meta.Identifier.ToString()))
                    {
                        distinct.Add(table);
                    }
                }

                var targetList = string.Join(",", distinct.Select(t => t.Meta.Identifier.ToString()));
                crossSource = CrossSourceClassifier.IsCrossSource(distinct.Select(t => ResolvedSource.From(t.Connector.ConnectorId, t.Meta)));

                if (hitlStepUpEnforcer is not null && distinct.Count > 0)
                {
                    var targets = distinct
                        .Select(t => new Autheris.Application.Security.HitLStepUpTableTarget(t.Meta.Identifier, t.Decision, t.Meta))
                        .ToList();
                    await hitlStepUpEnforcer.EnforceAsync(
                        new Autheris.Application.Security.HitLStepUpRequest(
                            Surface: "http:olap",
                            Principal: user,
                            TenantId: tenantId.Value,
                            RequesterSid: actorSid.Value,
                            Tables: targets,
                            CanonicalPayload: BuildOlapStepUpPayload(command)),
                        token).ConfigureAwait(false);
                }

                // Staged names (table and domain view) must be unique after sanitizing, or a reference could hit the wrong table.
                var stagedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var table in distinct)
                {
                    foreach (var name in OlapStagedNames.For(new OlapTableSource(table.Meta.Identifier, [], table.Meta)))
                    {
                        if (!stagedNames.Add(name))
                        {
                            logger.LogWarning("OLAP request denied: staged table names collide.");
                            return await DenyAsync(
                                403, "OLAP_TABLE_DENIED", $"Access denied to table '{table.RequestedName}'.", "STAGING_NAME_COLLISION",
                                crossSource, distinct.Count, targetList).ConfigureAwait(false);
                        }
                    }
                }

                // Phase B: gate and guardrails for cross-source requests.
                if (crossSource)
                {
                    var phaseB = EnforceCrossSource(distinct, inspection, command.Sql, crossOptions, token);
                    if (phaseB is { } denied)
                    {
                        return await DenyAsync(
                            denied.Status, denied.Code, denied.Message, denied.Reason, true, distinct.Count, targetList, denied.Detail).ConfigureAwait(false);
                    }
                }

                // Phase C: admission, governed reads, required audits.
                if (await AdmitCostAsync(user, command, inspection, cost, token).ConfigureAwait(false) is { } costRefusal)
                {
                    return costRefusal;
                }

                lease = await requestLimiter.TryAcquireAsync(tenantId.Value, token).ConfigureAwait(false);
                if (lease == null)
                {
                    return await CapacityRefusalAsync(crossSource, distinct.Count, targetList).ConfigureAwait(false);
                }

                cost.Ran = true;

                long maxBytesPerTable = Smaller(options.MaxStagedBytesPerTable, crossSource ? crossOptions.MaxStagedBytesPerTable : 0);
                long maxTotalBytes = Smaller(options.MaxTotalStagedBytes, crossSource ? crossOptions.MaxTotalStagedBytes : 0);
                int totalStagedRows = 0;
                int maxTotalStagedRows = options.MaxTotalStagedRows;

                foreach (var table in distinct)
                {
                    var meta = table.Meta;
                    var session = new ConnectorSessionContext(
                        Principal: user,
                        Tenant: tenantId,
                        AccessDecision: table.Decision,
                        ProjectedColumns: meta.Columns.Select(c => c.ColumnName).ToList(),
                        Arguments: new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase),
                        PushdownFilterSql: table.Decision.CombinedRowFilterSql,
                        Limit: options.MaxStagedRowsPerTable + 1,
                        Offset: 0);
                    session.Items[Autheris.Application.DataSources.IngressTransportContext.SessionItemKey] = _transportGate.Ingress;

                    // Architecture 2 / SQL2-5: the governed reader applies the row filter when the connector did not push it
                    // down, masks exactly once (SQL2-4) and checks the staging capacity before rows are kept (SQL2-2).
                    IReadOnlyList<IReadOnlyDictionary<string, object?>> maskedRows;
                    try
                    {
                        var read = await GovernedConnectorReader.ReadAsync(
                            table.Connector,
                            session,
                            meta,
                            new GovernedRowPolicy(
                                maskingProvider,
                                gatewayOptions.Value.DataMasking?.HmacKeyId,
                                MaskingDisabled: gatewayOptions.Value.IsColumnMaskingDisabled,
                                MaxRows: options.MaxStagedRowsPerTable,
                                MaxBytes: maxBytesPerTable),
                            token).ConfigureAwait(false);
                        maskedRows = read.Rows;
                    }
                    catch (ConnectorRowLimitExceededException)
                    {
                        return new OlapStagingOutcome(400, $"Table '{meta.Identifier}' exceeds maximum allowed staging rows ({options.MaxStagedRowsPerTable}).");
                    }

                    totalStagedRows += maskedRows.Count;
                    if (totalStagedRows > maxTotalStagedRows)
                    {
                        logger.LogWarning("OLAP request exceeded total staged rows limit across tables: {Total} > {Max}", totalStagedRows, maxTotalStagedRows);
                        return new OlapStagingOutcome(400, $"Total staged rows across all tables ({totalStagedRows}) exceeded maximum allowed limit ({maxTotalStagedRows}).");
                    }

                    totalStagedBytes += GovernedConnectorReader.EstimateBytes(maskedRows);
                    if (totalStagedBytes > maxTotalBytes)
                    {
                        logger.LogWarning("OLAP request exceeded total staged bytes limit: {Total} > {Max}", totalStagedBytes, maxTotalBytes);
                        return new OlapStagingOutcome(400, "The requested tables exceed the maximum allowed staging size.", ErrorCode: "OLAP_STAGING_TOO_LARGE");
                    }

                    if (!await TryAuditAsync("OLAP_TABLE_STAGED", meta.Identifier.ToQualifiedName(), "ALLOW", new
                    {
                        tenant = tenantId.Value,
                        sid = actorSid.Value,
                        table = meta.Identifier.ToQualifiedName(),
                        rowCount = maskedRows.Count,
                        sqlSha256 = sqlHash
                    }).ConfigureAwait(false))
                    {
                        return AuditFailure();
                    }

                    stagedCounts[meta.Identifier.ToString()] = maskedRows.Count;

                    // BC-OLAP-08: a denied column is not staged at all, so it behaves like a column that does not exist.
                    var visibleColumns = meta.Columns
                        .Where(c => table.Decision.GetColumnAccess(c.ColumnName) != ColumnAccessLevel.Deny)
                        .ToList();
                    sources.Add(new OlapTableSource(
                        meta.Identifier,
                        maskedRows,
                        meta with { Columns = visibleColumns },
                        MaskedColumns: MaskedColumnSet.For(meta, table.Decision)));
                }

                var sourceLabels = distinct
                    .Select(t => ResolvedSource.From(t.Connector.ConnectorId, t.Meta))
                    .ToList();

                return await ExecuteQueryAsync(
                    new QueryContext(
                        command, cost.EffectiveLimit, sources, crossSource, crossOptions.AllowNonEquiJoins, stagedCounts, totalStagedBytes, sourceLabels,
                        sqlHash, sqlLength, traceId, tenantId.Value, actorSid.Value, isDev, TryAuditAsync, AuditFailure),
                    token).ConfigureAwait(false);
            }

            // A request without tables is metered and takes the lease too: the engine work is bounded the same way.
            if (await AdmitCostAsync(user, command, inspection, cost, token).ConfigureAwait(false) is { } noTableCostRefusal)
            {
                return noTableCostRefusal;
            }

            lease = await requestLimiter.TryAcquireAsync(tenantId.Value, token).ConfigureAwait(false);
            if (lease == null)
            {
                return await CapacityRefusalAsync(false, 0, string.Empty).ConfigureAwait(false);
            }

            cost.Ran = true;

            return await ExecuteQueryAsync(
                new QueryContext(
                    command, cost.EffectiveLimit, sources, crossSource, crossOptions.AllowNonEquiJoins, stagedCounts, totalStagedBytes, [],
                    sqlHash, sqlLength, traceId, tenantId.Value, actorSid.Value, isDev, TryAuditAsync, AuditFailure),
                token).ConfigureAwait(false);
        }
        finally
        {
            lease?.Dispose();
        }
    }

    /// <summary>The state of one request that the query execution and its audit records need.</summary>
    private sealed record QueryContext(
        OlapQueryCommand Command,
        int? EffectiveLimit,
        List<OlapTableSource> Sources,
        bool CrossSource,
        bool AllowNonEquiJoins,
        Dictionary<string, int> StagedCounts,
        long StagedBytes,
        List<ResolvedSource> SourceLabels,
        string SqlHash,
        int SqlLength,
        string TraceId,
        string Tenant,
        string Sid,
        bool IsDev,
        Func<string, string, string, object, Task<bool>> TryAudit,
        Func<OlapStagingOutcome> AuditFailure);

    private async Task<OlapStagingOutcome> ExecuteQueryAsync(QueryContext ctx, CancellationToken token)
    {
        var command = ctx.Command;
        var sources = ctx.Sources;
        var crossSource = ctx.CrossSource;
        var stagedCounts = ctx.StagedCounts;
        var stagedBytes = ctx.StagedBytes;
        var sourceLabels = ctx.SourceLabels;
        var sqlHash = ctx.SqlHash;
        var sqlLength = ctx.SqlLength;
        var traceId = ctx.TraceId;
        var tenant = ctx.Tenant;
        var sid = ctx.Sid;
        var isDev = ctx.IsDev;
        var tryAudit = ctx.TryAudit;
        var auditFailure = ctx.AuditFailure;
        try
        {
            var queryRequest = new OlapQueryRequest(
                command.Sql, sources, ctx.EffectiveLimit, CrossSource: crossSource, AllowNonEquiJoins: ctx.AllowNonEquiJoins);
            var result = await olapEngine.ExecuteOlapQueryAsync(queryRequest, token).ConfigureAwait(false);

            if (!await tryAudit("OLAP_QUERY", string.Join(",", stagedCounts.Keys), "ALLOW", new
            {
                tenant,
                sid,
                tables = stagedCounts,
                stagedRowCount = stagedCounts.Values.Sum(),
                stagedBytes,
                resultRowCount = result.Rows.Count,
                totalRows = result.TotalRowCount,
                crossSource,
                transport = SqlTransports.Olap,
                sources = sourceLabels.Select(s => s.SourceLabel).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                connectors = sourceLabels.Select(s => s.ConnectorId).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                sqlSha256 = sqlHash,
                sqlLength,
                traceId
            }).ConfigureAwait(false))
            {
                return auditFailure();
            }

            return new OlapStagingOutcome(200, Result: result);
        }
        catch (OlapSqlRejectedException ex)
        {
            // Defence in depth: the engine re-validates the text; a rejection here means the pre-check and the engine disagreed.
            logger.LogWarning("OLAP engine rejected the SQL: {Code}", ex.Code);
            await tryAudit("OLAP_QUERY_FAILED", string.Join(",", stagedCounts.Keys), "DENY", FailureDetails(ex.Code)).ConfigureAwait(false);
            return new OlapStagingOutcome(
                ex.HttpStatus, ex.Message, ErrorCode: ex.Code);
        }
        catch (InvalidOperationException ex) when (HasCode(ex, DuckDbOlapEngine.CodeStagedRows))
        {
            logger.Warning(ex, "Max staged rows limit exceeded in OLAP query. ({Code})", DuckDbOlapEngine.CodeStagedRows);
            return new OlapStagingOutcome(400, "The requested tables exceed the maximum allowed staging size.", ErrorCode: "OLAP_STAGING_TOO_LARGE");
        }
        catch (SecurityException ex) when (HasCode(ex, DuckDbOlapEngine.CodeCapacity))
        {
            logger.Warning(ex, "OLAP engine concurrency limit reached. ({Code})", DuckDbOlapEngine.CodeCapacity);
            return new OlapStagingOutcome(429, "OLAP capacity limit reached. Please retry later.");
        }
        catch (SecurityException ex) when (HasCode(ex, DuckDbOlapEngine.CodeResultSize))
        {
            logger.Warning(ex, "OLAP query result byte budget exceeded. ({Code})", DuckDbOlapEngine.CodeResultSize);
            return new OlapStagingOutcome(400, "OLAP query result exceeded maximum allowed memory size.", ErrorCode: "OLAP_RESULT_TOO_LARGE");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.Error(ex, "Error executing DuckDB OLAP query. ({Code})", "EXECUTION_FAILED");
            if (stagedCounts.Count > 0)
            {
                await tryAudit("OLAP_QUERY_FAILED", string.Join(",", stagedCounts.Keys), "ALLOW", FailureDetails("EXECUTION_FAILED")).ConfigureAwait(false);
            }

            return new OlapStagingOutcome(400, "Analytical query execution failed.");
        }

        object FailureDetails(string reason) => new
        {
            tenant,
            sid,
            reason,
            tables = stagedCounts,
            crossSource,
            transport = SqlTransports.Olap,
            sqlSha256 = sqlHash,
            sqlLength,
            traceId
        };
    }

    internal static string BuildOlapStepUpPayload(OlapQueryCommand command)
    {
        var sb = new System.Text.StringBuilder(command.Sql.Length + 32);
        sb.Append("v2|sql=");
        Autheris.Application.Security.StepUpPayloadCanonicalizer.AppendLengthPrefixed(sb, command.Sql);
        sb.Append("|limit=");
        Autheris.Application.Security.StepUpPayloadCanonicalizer.AppendIntOrNull(sb, command.Limit);
        return sb.ToString();
    }

    private static bool HasCode(Exception ex, string code) =>
        ex.Data[DuckDbOlapEngine.ErrorCodeKey] is string actual && string.Equals(actual, code, StringComparison.Ordinal);

    // Options are validated at start-up (all limits > 0), so no fallback values are needed here.
    private static long Smaller(long configured, long crossSourceValue) =>
        crossSourceValue > 0 ? Math.Min(configured, crossSourceValue) : configured;

    /// <summary>
    /// Resolves and authorizes one requested table using point lookup for 3-part names or bounded filtered paging for bare/2-part names.
    /// </summary>
    private async Task<TableMetadata?> ResolveUniqueUnqualifiedTableAsync(string rawTableName, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(rawTableName) ||
            rawTableName.AsSpan().IndexOfAny('\0', '\r', '\n') >= 0)
        {
            return null;
        }

        string? schema = null;
        string namePrefix;
        var dotIndex = rawTableName.IndexOf('.', StringComparison.Ordinal);
        if (dotIndex >= 0)
        {
            if (rawTableName.IndexOf('.', dotIndex + 1, StringComparison.Ordinal) >= 0)
            {
                return null;
            }

            schema = rawTableName[..dotIndex];
            namePrefix = rawTableName[(dotIndex + 1)..];
            if (string.IsNullOrWhiteSpace(schema) ||
                string.IsNullOrWhiteSpace(namePrefix) ||
                schema.Length > Autheris.Application.Catalog.CatalogTableQuery.MaxFilterLength ||
                namePrefix.Length > Autheris.Application.Catalog.CatalogTableQuery.MaxFilterLength)
            {
                return null;
            }
        }
        else
        {
            if (rawTableName.Length > Autheris.Application.Catalog.CatalogTableQuery.MaxFilterLength)
            {
                return null;
            }

            namePrefix = rawTableName;
        }

        var matches = await Autheris.Application.Catalog.CatalogTablePageReader.ReadAllAsync(
            metadataRepository,
            new Autheris.Application.Catalog.CatalogTableQuery(
                Schema: schema,
                NamePrefix: namePrefix,
                Limit: Autheris.Application.Catalog.CatalogTableQuery.MaxLimit),
            t => string.Equals(t.Identifier.TableName, rawTableName, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(t.Identifier.ToQualifiedName(), rawTableName, StringComparison.OrdinalIgnoreCase),
            ct: ct).ConfigureAwait(false);
        return matches.Count == 1 ? matches[0] : null;
    }

    private async Task<(ResolvedTable? Table, Denial? Denial)> ResolveAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        string rawTableName,
        bool isDev,
        Dictionary<string, TableMetadata?> bareCache,
        CancellationToken ct)
    {
        TableMetadata? meta = null;
        if (TableIdentifier.TryParse(rawTableName, out var parsedId))
        {
            meta = await metadataRepository.GetTableMetadataAsync(parsedId, ct).ConfigureAwait(false);
        }
        else if (!bareCache.TryGetValue(rawTableName, out meta))
        {
            // BC-OLAP-05: a bare or schema.table name that matches more than one table is as good as unknown (never first-match).
            meta = await ResolveUniqueUnqualifiedTableAsync(rawTableName, ct).ConfigureAwait(false);
            bareCache[rawTableName] = meta;
        }

        if (meta == null || !meta.Table.IsActive)
        {
            logger.LogWarning("OLAP request table '{Table}' not found in metadata catalog.", rawTableName);
            return (null, new Denial(new OlapStagingOutcome(
                isDev ? 404 : 403,
                isDev ? $"Table '{rawTableName}' not found in metadata catalog." : $"Access denied to table '{rawTableName}'.")));
        }

        // SR-H-06: tenant/global data-source allowlists apply before any access decision or read.
        try
        {
            DataSourceAllowlistGuard.EnsureAllowed(
                gatewayOptions.Value.WebSql ?? new WebSqlOptions(), tenantId,
                meta.Identifier.Domain);
        }
        catch (WebSqlPolicyException)
        {
            logger.LogWarning("OLAP request denied: data source of table {Table} is not allowed for the tenant.", meta.Identifier);
            return (null, new Denial(new OlapStagingOutcome(403, $"Access denied to table '{rawTableName}'.")));
        }

        // 05 / RR-L3-04 / Architecture 1: one access decision (consents, RLS)
        // without leaking internal policy details.
        var decision = await accessResolver.ResolveAccessAsync(user, meta.Identifier, meta, tenantId, ct).ConfigureAwait(false);
        if (!decision.IsAllowed)
        {
            logger.LogWarning("ABAC access denied for table {Table}: {Reasons}", meta.Identifier, string.Join("; ", decision.DeniedReasons));
            return (null, new Denial(new OlapStagingOutcome(
                403,
                isDev ? $"Access denied to table '{meta.Identifier}': {string.Join("; ", decision.DeniedReasons)}" : $"Access denied to table '{rawTableName}'.")));
        }

        // Issue #447 C5: after the tenant allowlist and the access decision, before any source is touched.
        await _transportGate.EnsureCatalogSourceAsync(DataSourceAllowlistGuard.LogicalDataSource(meta), ct).ConfigureAwait(false);

        // MISC-03: the rule that GraphQL/WebSQL/streams enforce also holds for OLAP staging. The client SQL runs after staging, so it never
        // counts; only the tenant column, the typed row policy and whole identifiers of the decision's row filter do.
        try
        {
            Autheris.Application.DataSources.Services.RequiredFilterColumnRule.Enforce(meta, decision, clientConstrainedColumns: null, tenantColumnCounts: true);
        }
        catch (TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException ex)
        {
            return (null, new Denial(MapException(ex, isDev)));
        }

        bool canUseConnector = connectorRegistry.TryGetConnectorForTable(meta.Identifier, out var connector) &&
            connector != null &&
            (meta.Table.DataSourceType == DataSourceType.Sql ||
             (!string.Equals(connector.ConnectorId, "default-sql", StringComparison.OrdinalIgnoreCase) &&
              !string.Equals(connector.ConnectorId, "sql", StringComparison.OrdinalIgnoreCase)));

        if (!canUseConnector || connector == null)
        {
            logger.LogWarning("No active connector registered for table {Table}", meta.Identifier);
            return (null, new Denial(new OlapStagingOutcome(
                isDev ? 502 : 403,
                isDev ? $"No active connector registered for table '{meta.Identifier}'." : $"Access denied to table '{rawTableName}'.")));
        }

        return (new ResolvedTable(rawTableName, meta, decision, connector), null);
    }

    private sealed record PhaseBDenial(int Status, string Code, string Message, string Reason, string? Detail = null);

    /// <summary>
    /// Phase B (cross-source only): unsupported source types, the federation gate (switch and transport), the cross-source table budget
    /// and the SQL guardrails. Returns the denial, or null when the request may proceed. No source is read here.
    /// </summary>
    private PhaseBDenial? EnforceCrossSource(
        List<ResolvedTable> tables,
        OlapSqlInspection inspection,
        string sql,
        CrossSourceOptions crossOptions,
        CancellationToken ct)
    {
        if (tables.Any(t => t.Meta.Table.DataSourceType is DataSourceType.HttpPlugin or DataSourceType.LakehouseIceberg or DataSourceType.LakehouseDelta))
        {
            return new PhaseBDenial(
                403, "OLAP_SOURCE_UNSUPPORTED", "The requested data source type is not supported for cross-source queries.", "UNSUPPORTED_SOURCE_TYPE");
        }

        try
        {
            federationGate.EnsureAllowed(SqlTransports.Olap);
        }
        catch (WebSqlPolicyException ex)
        {
            logger.LogWarning("OLAP cross-source request denied by the federation gate ({TableCount} tables).", tables.Count);
            return new PhaseBDenial(
                403, "OLAP_CROSS_SOURCE_DENIED", FederationGate.DeniedMessage, "FEDERATION_GATE", ex.Message);
        }

        int maxTables = crossOptions.MaxTableCount;
        if (tables.Count > maxTables)
        {
            return new PhaseBDenial(
                400, "OLAP_TABLE_COUNT", $"Cross-source OLAP request exceeds maximum allowed distinct table count of {maxTables}.", "TABLE_COUNT");
        }

        try
        {
            EnforceSqlGuardrails(tables, inspection, sql, crossOptions, ct);
        }
        catch (OlapSqlRejectedException ex)
        {
            return new PhaseBDenial(
                ex.HttpStatus, ex.Code, ex.Message, ex.Code);
        }

        return null;
    }

    /// <summary>
    /// BC-OLAP-02/03/17: the DuckDB AST policy (function allowlist, construct blocklist, staged tables only) AND the gateway analyzer
    /// (join/filter column references for 01). The column guardrail is a policy-consistency control; the
    /// confidentiality boundary is masking before staging.
    /// </summary>
    private void EnforceSqlGuardrails(
        List<ResolvedTable> tables, OlapSqlInspection inspection, string sql, CrossSourceOptions crossOptions, CancellationToken ct)
    {
        var stagedNames = tables
            .SelectMany(t => OlapStagedNames.For(new OlapTableSource(t.Meta.Identifier, [], t.Meta)))
            .ToList();
        OlapSqlPolicy.EnforceCrossSource(inspection, stagedNames, crossOptions.AllowNonEquiJoins);

        SqlQueryMetadata metadata;
        try
        {
            metadata = sqlEngine.Analyze(sql.AsMemory(), AnalysisTokenOptions, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new OlapSqlRejectedException(OlapSqlRejectionReason.GatewayDialectRequired);
        }

        if (metadata.StatementType != SqlStatementType.Select ||
            metadata.TableFunctionCalls is { Count: > 0 } ||
            metadata.HasSessionProperties ||
            metadata.HasInlineFunctionDefinitions ||
            (metadata.FunctionCalls?.Any(f => !OlapSqlPolicy.AllowedFunctions.Contains(f)) ?? false))
        {
            throw new OlapSqlRejectedException(OlapSqlRejectionReason.ConstructNotAllowed);
        }

        bool hasJoinReferences = metadata.JoinColumnReferences is { Count: > 0 };
        if (!crossOptions.AllowNonEquiJoins && !hasJoinReferences && (metadata.JoinCount > 0 || metadata.ReferencedTables.Count > 1))
        {
            throw new OlapSqlRejectedException(OlapSqlRejectionReason.ConstructNotAllowed);
        }

        foreach (var target in metadata.ReferencedTables)
        {
            var owner = tables.FirstOrDefault(t =>
                string.Equals(t.Meta.Identifier.TableName, target.TableName, StringComparison.OrdinalIgnoreCase) ||
                OlapStagedNames.For(new OlapTableSource(t.Meta.Identifier, [], t.Meta))
                    .Any(n => string.Equals(n, target.TableName, StringComparison.OrdinalIgnoreCase)));
            if (owner == null)
            {
                throw new OlapSqlRejectedException(OlapSqlRejectionReason.ConstructNotAllowed);
            }

            try
            {
                GovernedSqlExecutionService.EnforceMaskedColumnGuardrails(target, owner.Meta, owner.Decision, metadata);
            }
            catch (WebSqlPolicyException ex)
            {
                // The guardrail text names column, table and rule; it is never logged, audited or returned (type name and code only).
                logger.LogWarning("OLAP masked-column guardrail denied the statement ({Code}, {ExceptionType}).", OlapSqlRejectedException.ColumnPolicy, ex.GetType().Name);
                throw new OlapSqlRejectedException(OlapSqlRejectionReason.ColumnPolicy, ex);
            }
        }
    }
}
