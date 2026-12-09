namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TableDecision = (Autheris.Domain.Interfaces.TableAccessDecision Decision, Autheris.Domain.Model.TableMetadata Meta, System.Collections.Generic.IReadOnlySet<string>? SensitivityOnlyMasked);

/// <summary>
/// F-SQL-02 (phase 1, read): Governed execution of a declared stored procedure.
/// Row isolation is enforced by the database (SECURITY POLICY + SESSION_CONTEXT, see ADR-018); the gateway enforces
/// consents on all referenced tables, column deny/mask on the result set (unknown columns are removed, fail-closed)
/// and writes a synchronous audit entry before any data is returned.
/// </summary>
public sealed partial class GovernedProcedureExecutionService : IProcedureExecutionService, ISnapshotAwareProcedureExecutionService
{
    /// <summary>The one message of every pre-visibility failure; never contains the name or the reason.</summary>
    public const string NotFoundMessage = "Procedure endpoint not found.";

    internal const string UnavailableMessage = "Procedure endpoint is currently unavailable.";
    private const string InvalidTargetMarker = "<invalid>";

    private static readonly Regex TargetNameRegex = new(
        @"^[A-Za-z0-9_.\-]{1,128}\z", RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

    private readonly IConsentCacheService? _consentCache;
    private readonly IProcedureRegistry _registry; private readonly IProcedureInvoker _invoker;
    private readonly IOptions<GatewayOptions> _options; private readonly ITableMetadataRepository? _tableRepository;
    private readonly IConsentRepository? _consentRepository; private readonly IConsentResolutionService? _consentResolution;
    private readonly IColumnMaskingProvider? _masking;
    private readonly IAuditLogRepository _audit; private readonly Autheris.Application.Audit.IAuditWriter _auditWriter;
    private readonly IClientIpResolver? _clientIpResolver;
    private readonly IProcedureRowScopeResolver? _rowScope;
    private readonly ILogger<GovernedProcedureExecutionService>? _logger;
    private readonly ITableReadConcurrencyGate? _concurrencyGate;
    private readonly ProcedureDenialAuditLimiter _denialAuditLimiter;
    private readonly Autheris.Application.DataSources.IDataSourceTransportGate _transportGate;

    private readonly Autheris.Application.VirtualFilters.IMandatoryRowFilterResolver? _mandatoryFilters;
    private readonly Autheris.Application.Policy.TypedPolicySources? _typedPolicies;
    private readonly IAccessProfileRepository? _accessProfileRepository;
    private readonly Microsoft.Extensions.Caching.Memory.IMemoryCache? _memoryCache;
    private readonly Autheris.Application.Policy.Interfaces.IAccessProfileCache? _accessProfileCache;
    private readonly Autheris.Application.Policy.Pdp.IAccessDecisionPoint? _accessDecisionPoint;
    private readonly Autheris.Application.Usage.IUsageRecorder? _usageRecorder;
    private readonly Autheris.Application.State.IDistributedClusterStateProvider? _clusterState;
    private readonly Autheris.Application.Common.Quota.IScopeQueryExecutionGuard _scopeGuard;

    public GovernedProcedureExecutionService(
        IProcedureRegistry registry,
        IProcedureInvoker invoker,
        IOptions<GatewayOptions> options,
        IAuditLogRepository audit,
        ITableMetadataRepository? tableRepository = null,
        IConsentRepository? consentRepository = null,
        IConsentResolutionService? consentResolution = null,
        IColumnMaskingProvider? masking = null,
        IClientIpResolver? clientIpResolver = null,
        ILogger<GovernedProcedureExecutionService>? logger = null,
        IProcedureRowScopeResolver? rowScope = null,
        IConsentCacheService? consentCache = null,
        Autheris.Application.VirtualFilters.IMandatoryRowFilterResolver? mandatoryFilters = null,
        IAccessProfileRepository? accessProfileRepository = null,
        Microsoft.Extensions.Caching.Memory.IMemoryCache? memoryCache = null,
        Autheris.Application.Policy.Interfaces.IAccessProfileCache? accessProfileCache = null,
        Autheris.Application.Policy.TypedPolicySources? typedPolicies = null,
        Autheris.Application.Audit.IAuditWriter? auditWriter = null,
        ITableReadConcurrencyGate? concurrencyGate = null,
        ProcedureDenialAuditLimiter? denialAuditLimiter = null,
        Autheris.Application.DataSources.IDataSourceTransportGate? transportGate = null,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint? accessDecisionPoint = null,
        Autheris.Application.Usage.IUsageRecorder? usageRecorder = null,
        Autheris.Application.Products.IDataProductRepository? productRepository = null,
        Autheris.Application.State.IDistributedClusterStateProvider? clusterState = null,
        Microsoft.Extensions.DependencyInjection.IServiceProviderIsService? servicePresence = null,
        Autheris.Application.Security.IHitLStepUpEnforcer? hitlStepUpEnforcer = null,
        Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? scopeGuard = null)
    {
        _scopeGuard = scopeGuard ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;
        _hitlStepUpEnforcer = hitlStepUpEnforcer;
        _clusterState = clusterState;
        _products = productRepository;
        _accessDecisionPoint = accessDecisionPoint ?? Autheris.Application.Policy.Pdp.AccessDecisionPointFallback.CreateOrThrow(
            servicePresence,
            nameof(GovernedProcedureExecutionService),
            () => new Autheris.Application.Policy.Pdp.AccessDecisionPoint(
                options,
                consentResolution,
                consentRepository,
                consentCache,
                clientIpResolver,
                mandatoryFilters,
                accessProfileRepository: accessProfileRepository,
                memoryCache: memoryCache,
                accessProfileCache: accessProfileCache,
                typedPolicies: typedPolicies,
                productRepository: productRepository));
        _transportGate = transportGate ?? Autheris.Application.DataSources.TransportGateFallback.Current;
        _concurrencyGate = concurrencyGate;
        _denialAuditLimiter = denialAuditLimiter ?? new ProcedureDenialAuditLimiter();
        _typedPolicies = typedPolicies;
        _mandatoryFilters = mandatoryFilters;
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _invoker = invoker ?? throw new ArgumentNullException(nameof(invoker));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _auditWriter = auditWriter ?? new Autheris.Application.Audit.AuditWriter(_audit, Microsoft.Extensions.Logging.Abstractions.NullLogger<Autheris.Application.Audit.AuditWriter>.Instance);
        _tableRepository = tableRepository; _consentRepository = consentRepository;
        _consentResolution = consentResolution; _masking = masking;
        _clientIpResolver = clientIpResolver;
        _logger = logger; _rowScope = rowScope;
        _consentCache = consentCache;
        _accessProfileRepository = accessProfileRepository;
        _memoryCache = memoryCache; _accessProfileCache = accessProfileCache;
        _usageRecorder = usageRecorder;
    }

    /// <summary>
    /// Runs the call under the caller's per-scope limits (concurrency, duration, result rows) on every ingress (REST, WebSQL
    /// <c>CALL</c>, MCP, GraphQL). A call nested in an outer lease (MCP tool, GraphQL operation) shares that lease and its slot.
    /// </summary>
    public Task<GovernedProcedureResult> ExecuteAsync(
        string name,
        IReadOnlyDictionary<string, object?>? rawInputs,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return _scopeGuard.RunAsync(
            user,
            apiKey: null,
            Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.ResolveClientIp(_clientIpResolver),
            (lease, scopedCt) => ExecuteScopedAsync(name, rawInputs, user, tenantId, lease, scopedCt),
            ct);
    }

    private async Task<GovernedProcedureResult> ExecuteScopedAsync(
        string name,
        IReadOnlyDictionary<string, object?>? rawInputs,
        ClaimsPrincipal user,
        TenantId tenantId,
        Autheris.Application.Common.Quota.ScopeExecutionLease lease,
        CancellationToken ct)
    {
        string traceId = Activity.Current?.TraceId.ToString() ?? Guid.NewGuid().ToString("N");

        // 1. Registry lookup. An unknown name runs the visibility stage against a placeholder that is never visible (the same
        // identity, metadata, consent and grant reads as an invisible procedure: no existence timing oracle), is audited through
        // the same writer as every denial (one awaited write, no early return) and is answered exactly like an invisible procedure (04).
        if (string.IsNullOrWhiteSpace(name) ||
            !_registry.TryGet(tenantId, name, out var registered) ||
            registered == null ||
            (registered.Definition.TenantId is { } procTenant && !string.Equals(procTenant, tenantId.Value, StringComparison.OrdinalIgnoreCase)))
        {
            await EvaluateUnknownAsync(user, tenantId, ct).ConfigureAwait(false);
            RecordUnknownProcedureUsage(name, user, tenantId);
            await AuditUnknownAsync(name, user, tenantId, traceId, ct).ConfigureAwait(false);
            throw new KeyNotFoundException(NotFoundMessage);
        }

        var definition = registered.Definition;

        // 1a. Write-mode guard: a write procedure is executable only as a data product, on a wired transport and for a caller whose token
        // permits writes. Anything else is not visible, answered exactly like an unknown name (including the placeholder visibility
        // stage), before anything caller-controlled is looked at.
        if (definition.Mode != ProcedureMode.Read && !WriteCallAllowed(definition, user))
        {
            await EvaluateUnknownAsync(user, tenantId, ct).ConfigureAwait(false);
            var denyUser = user.GetUserSid() ?? new Sid("anonymous");
            RecordProcedureUsage(definition, tenantId, denyUser, Autheris.Application.Usage.UsageOutcome.DenyAccess, 0, false);
            await AuditAsync("PROCEDURE_DENIED", "DENY", definition, tenantId, denyUser, new { reason = "write-mode" }, traceId, ct).ConfigureAwait(false);
            throw new KeyNotFoundException(NotFoundMessage);
        }

        var sw = Stopwatch.StartNew();
        var userSid = user.GetUserSid() ?? new Sid("anonymous");

        // 2. Visibility (404): identity, role gate, table set and consent. Nothing caller-controlled (parameters, state) is
        // looked at before this stage has passed (no existence, health or parameter oracle).
        var visibility = await EvaluateVisibilityAsync(registered, user, tenantId, traceId, ct).ConfigureAwait(false);
        if (!visibility.Visible)
        {
            RecordProcedureUsage(definition, tenantId, userSid, Autheris.Application.Usage.UsageOutcome.DenyAccess, 0, false);
            await AuditAsync("PROCEDURE_DENIED", "DENY", definition, tenantId, userSid, new { reason = visibility.Reason }, traceId, ct).ConfigureAwait(false);
            throw new KeyNotFoundException(NotFoundMessage);
        }

        // 3. Availability (503), only for callers that may see the procedure.
        if (registered.State != ProcedureState.Active || registered.Validation == null)
        {
            throw new ProcedureUnavailableException(UnavailableMessage);
        }

        var decisions = visibility.Decisions;

        await EnforceProcedureStepUpAsync(definition.Name, rawInputs, user, tenantId, userSid, decisions, ct).ConfigureAwait(false);

        // 4. Concurrency lease (429), after visibility and availability; released in the single finally below.
        List<IDisposable>? leases;
        try
        {
            leases = await AcquireLeasesAsync(decisions, user, tenantId, ct).ConfigureAwait(false);
        }
        catch (GatewayThrottledException)
        {
            RecordProcedureUsage(definition, tenantId, userSid, Autheris.Application.Usage.UsageOutcome.DenyRateLimit, 0, false);
            await AuditAsync("PROCEDURE_THROTTLED", "DENY", definition, tenantId, userSid, new { reason = "concurrency" }, traceId, ct).ConfigureAwait(false);
            throw;
        }

        try
        {
            // 5. Input validation (unknown and context-bound parameters are rejected, never ignored)
            var values = ValidateInputs(definition, rawInputs, out int? requestedLimit);

            // Transport gate: one check of the definition source and every governed table's source before any database access; a blank one is denied.
            var sources = new List<string?>(decisions.Count + 1)
            {
                string.IsNullOrWhiteSpace(definition.DataSource) ? _options.Value.SqlEndpoints.Procedures.ConnectionName : definition.DataSource
            };
            if (!IsProduct(definition))
            {
                // A product decision names the reserved product source, which is no data source of the transport gate.
                sources.AddRange(decisions.Values.Select(d => string.IsNullOrWhiteSpace(d.Meta.Table.SourceName) ? d.Meta.Identifier.Domain : d.Meta.Table.SourceName));
            }
            await _transportGate.EnsureCatalogSourcesAsync(sources, ct).ConfigureAwait(false);

            // 6. Call (security context goes into the read-only SESSION_CONTEXT)
            var context = new ProcedureSecurityContext(
                tenantId.Value,
                userSid.Value,
                user.FindFirst("purpose")?.Value ?? user.FindFirst("purpose_id")?.Value);

            if (definition.Mode == ProcedureMode.Write)
            {
                return await ExecuteWriteProductAsync(definition, values, visibility, context, tenantId, userSid, traceId, sw, ct).ConfigureAwait(false);
            }

            // 6a. Row budget, decided before the invoke from the visibility decisions: a scoped call scans up
            // to MaxScanRows raw rows (the limit is applied after the row scope), an unscoped call reads the limit itself.
            var procedureOptions = _options.Value.SqlEndpoints.Procedures;
            int effectiveLimit = lease.ClampRows(requestedLimit ?? procedureOptions.MaxRows);
            bool scoped = IsRowScoped(definition, decisions, out var resultDecision);
            int rowBudget = scoped ? procedureOptions.EffectiveMaxScanRows : effectiveLimit;

            RawProcedureResult raw;
            try
            {
                raw = await _invoker.ExecuteReadAsync(definition, values, context, rowBudget, ct).ConfigureAwait(false);
            }
            catch (ProcedureBusinessException bex)
            {
                // number/SQLSTATE and ids only, never the database message text.
                _logger?.LogWarning(
                    "Procedure '{Procedure}' rejected the request: number {Number}, sqlState {SqlState}, trace {TraceId}.",
                    definition.ProcedureName, bex.ErrorNumber, bex.SqlState, traceId);
                // D-7: resolve the operator-declared entry; the audit carries the mapped code only (never the message).
                var mapped = definition.ErrorCodes.FirstOrDefault(e =>
                    (e.Number is not null && e.Number == bex.ErrorNumber) || (e.SqlState is not null && e.SqlState == bex.SqlState));
                RecordProcedureUsage(definition, tenantId, userSid, Autheris.Application.Usage.UsageOutcome.DenyOther, 0, false);
                await AuditAsync(
                    "PROCEDURE_REJECTED", "DENY", definition, tenantId, userSid,
                    new { reason = "business-error", number = bex.ErrorNumber, sqlState = bex.SqlState, mappedCode = mapped?.Code }, traceId, ct).ConfigureAwait(false);
                throw new ProcedureBusinessException(bex.ErrorNumber, bex.SqlState, traceId, mapped?.Code, mapped?.Message);
            }
            catch (DbException dbx)
            {
                // driver text (messages, inner exceptions) may contain values; log the type and number only.
                _logger?.LogError(
                    "Stored procedure endpoint '{Procedure}' failed with {ExceptionType} (number {Number}, trace {TraceId}).",
                    definition.ProcedureName, dbx.GetType().Name, DbErrorNumber(dbx), traceId);
                RecordProcedureUsage(definition, tenantId, userSid, Autheris.Application.Usage.UsageOutcome.Error, 0, false);
                await AuditAsync("PROCEDURE_FAILED", "DENY", definition, tenantId, userSid, new { reason = dbx.GetType().Name }, traceId, ct).ConfigureAwait(false);
                throw;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // exception type only; never the message, inner exceptions or ToString (may carry values).
                _logger?.LogError(
                    "Stored procedure endpoint '{Procedure}' failed with {ExceptionType} (trace {TraceId}).",
                    definition.ProcedureName, ex.GetType().Name, traceId);
                RecordProcedureUsage(definition, tenantId, userSid, Autheris.Application.Usage.UsageOutcome.Error, 0, false);
                await AuditAsync("PROCEDURE_FAILED", "DENY", definition, tenantId, userSid, new { reason = ex.GetType().Name }, traceId, ct).ConfigureAwait(false);
                throw;
            }

            // 6b. Row scope: keep only the rows the consent row filter of the result table allows, THEN cut to the limit
            // (the cut never precedes the scope; a scope failure stays fail-closed).
            int rowsRemovedByScope = 0;
            bool truncated = raw.MoreRowsAvailable;
            bool scanCapReached = scoped && raw.MoreRowsAvailable;
            if (scoped)
            {
                var scopedRaw = await ApplyRowScopeAsync(definition, raw, resultDecision.Decision, resultDecision.Meta, registered.Validation.ResultColumnSources, context, tenantId, userSid, traceId, ct).ConfigureAwait(false);
                rowsRemovedByScope = raw.Rows.Count - scopedRaw.Rows.Count;
                // 'truncated' may be true when the scan cap was hit with few (or no) in-scope rows. Accepted by
                // a coarse signal only, it reveals nothing about which rows exist.
                truncated = scopedRaw.Rows.Count > effectiveLimit || raw.MoreRowsAvailable;
                raw = scopedRaw.Rows.Count > effectiveLimit
                    ? new RawProcedureResult(scopedRaw.Columns, scopedRaw.Rows.Take(effectiveLimit).ToList(), raw.MoreRowsAvailable, scopedRaw.ColumnDescriptions)
                    : scopedRaw;
            }

            // 7. Result-set governance (deny / mask / drop unknown columns)
            var governed = IsProduct(definition)
                ? GovernProductResult(definition, raw, decisions, tenantId)
                : GovernResult(definition, raw, decisions, registered.Validation.ResultColumnSources, tenantId);

            // 8. Synchronous audit BEFORE data leaves the gateway (fail-closed: an audit failure aborts the response)
            await AuditAsync(
                "PROCEDURE_EXECUTE",
                "ALLOW",
                definition,
                tenantId,
                userSid,
                new
                {
                    mode = definition.Mode.ToString(),
                    productId = visibility.Product?.Id,
                    definitionHash = visibility.Product?.DefinitionHash,
                    rowCount = governed.Rows.Count,
                    truncated,
                    scanCapReached,
                    effectiveLimit,
                    rowsRemovedByScope,
                    virtual_filters = decisions
                        .Where(d => d.Value.Decision.AppliedVirtualFilters is { Count: > 0 })
                        .ToDictionary(d => d.Key.ToString(), d => d.Value.Decision.AppliedVirtualFilters),
                    returnedColumns = governed.Columns.Count,
                    droppedColumns = raw.Columns.Count - governed.Columns.Count,
                    parameterHashes = HashParameters(values)
                },
                traceId,
                ct).ConfigureAwait(false);

            RecordProcedureUsage(
                definition,
                tenantId,
                userSid,
                Autheris.Application.Usage.UsageOutcome.Allow,
                governed.Rows.Count,
                true,
                ExtractDecisionGrants(decisions.Values.Select(d => d.Decision)));
            return new GovernedProcedureResult(
                governed.Columns,
                governed.Rows,
                governed.Rows.Count,
                truncated,
                sw.ElapsedMilliseconds,
                governed.AnyMasked,
                governed.ColumnDescriptions,
                governed.MaskedColumns,
                BuildDatasetFacts(decisions));
        }
        finally
        {
            ReleaseLeases(leases);
        }
    }

    public Task<bool> IsVisibleAsync(RegisteredProcedure procedure, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
        IsVisibleAsync(procedure, user, tenantId, knownTables: null, ct);

    public async Task<bool> IsVisibleAsync(
        RegisteredProcedure procedure,
        ClaimsPrincipal user,
        TenantId tenantId,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(procedure);
        ArgumentNullException.ThrowIfNull(user);
        if (procedure.State != ProcedureState.Active)
        {
            // Not visible, at the cost of an invisible procedure (no state or existence timing oracle).
            await EvaluateUnknownAsync(user, tenantId, knownTables, ct).ConfigureAwait(false);
            return false;
        }

        var visibility = await EvaluateVisibilityAsync(procedure, user, tenantId, traceId: null, ct, knownTables).ConfigureAwait(false);
        return visibility.Visible;
    }

    /// <summary>
    /// 01/02/10: the visibility stage. Every failure except cancellation (including an unexpected exception) is
    /// "not visible"; nothing from the caller or the exception reaches the response.
    /// </summary>
    internal async Task<ProcedureVisibility> EvaluateVisibilityAsync(
        RegisteredProcedure registered,
        ClaimsPrincipal user,
        TenantId tenantId,
        string? traceId,
        CancellationToken ct,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables = null)
    {
        var definition = registered.Definition;
        try
        {
            bool consentBypassed = _options.Value.IsConsentBypassed;
            var sidNullable = user.GetUserSid();
            if (sidNullable == null && !consentBypassed)
            {
                return ProcedureVisibility.Hidden("identity");
            }

            var userSid = sidNullable ?? new Sid("anonymous");
            if (definition.RequiredRoles.Count > 0 && !HasAnyRole(user, definition.RequiredRoles))
            {
                return ProcedureVisibility.Hidden("role");
            }

            if (IsProduct(definition))
            {
                return await EvaluateProductVisibilityAsync(definition, user, userSid, tenantId, consentBypassed, ct, knownTables).ConfigureAwait(false);
            }

            // Table set: one definition shared with the AI guardrail. Zero tables is never visible (nothing could be consent-checked).
            var tableKeys = registered.GovernedTableKeys();
            if (tableKeys.Count == 0)
            {
                return ProcedureVisibility.Hidden("no-result-table");
            }

            var decisions = new Dictionary<string, TableDecision>(StringComparer.OrdinalIgnoreCase);
            foreach (var key in tableKeys)
            {
                // A consent row filter on the result table is enforced after the call by a key match (RowScopeKey);
                // on every other table it cannot be enforced and denies the call.
                bool allowRowFilter = definition.RowScopeKey.Count > 0 && _rowScope != null && IsResultTable(definition, key);
                var evaluated = await EvaluateTableAsync(definition.CatalogDomain, key, user, userSid, tenantId, consentBypassed, allowRowFilter, ct, knownTables).ConfigureAwait(false);
                if (evaluated == null)
                {
                    return ProcedureVisibility.Hidden("consent");
                }

                decisions[key] = evaluated.Value;
            }

            return new ProcedureVisibility(true, string.Empty, decisions);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Type only: the exception text can name tables, filters or values.
            _logger?.LogError(
                "Procedure '{Procedure}': the visibility stage failed with {ExceptionType} (trace {TraceId}); treated as not visible.",
                definition.Name, ex.GetType().Name, traceId);
            return ProcedureVisibility.Hidden("visibility-error");
        }
    }

    private async Task AuditUnknownAsync(string? name, ClaimsPrincipal user, TenantId tenantId, string traceId, CancellationToken ct)
    {
        // only authenticated callers, rate limited per tenant and SID; anonymous (bypass) callers are not audited.
        var sid = user.GetUserSid();
        if (sid == null)
        {
            return;
        }

        if (!_denialAuditLimiter.TryAcquire(tenantId.Value, sid.Value.Value))
        {
            long dropped = _denialAuditLimiter.Dropped;
            if (dropped == 1 || dropped % 100 == 0)
            {
                _logger?.LogInformation("Unknown-procedure denial audit rate limit reached; {Dropped} audit rows dropped so far.", dropped);
            }

            return;
        }

        string target = name != null && TargetNameRegex.IsMatch(name) ? name : InvalidTargetMarker;
        await AuditAsync("PROCEDURE_DENIED", "DENY", target, tenantId, sid.Value, new { reason = "unknown" }, traceId, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// 06/07: one lease per consent-checked table in ordinal order of the qualified name, key and limit exactly as in
    /// the SQL path (so both share one budget). A partial acquisition is rolled back. Limit greater than zero without a gate
    /// fails closed.
    /// </summary>
    private async ValueTask<List<IDisposable>?> AcquireLeasesAsync(Dictionary<string, TableDecision> decisions, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct)
    {
        int max = _options.Value.DataSources?.MaxConcurrentReadsPerUserAndTable ?? 0;
        if (max <= 0)
        {
            return null;
        }

        if (_concurrencyGate == null)
        {
            throw new InvalidOperationException("The table read concurrency gate is not configured although a limit is set (fail-closed).");
        }

        string sid = user.FindFirst(ClaimTypes.PrimarySid)?.Value
                     ?? user.FindFirst("sub")?.Value
                     ?? "anonymous";
        var tableSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in decisions.Values)
        {
            tableSet.Add(d.Meta.Identifier.ToQualifiedName());
        }

        var keys = new List<string>(tableSet.Count);
        foreach (var table in tableSet)
        {
            keys.Add($"{tenantId.Value}|{sid}|{table}".ToLowerInvariant());
        }

        // The gate orders the keys and shares one wait budget across them.
        var wait = TimeSpan.FromMilliseconds(_options.Value.DataSources?.TableReadWaitTimeoutMs ?? 0);
        var lease = await _concurrencyGate.EnterAsync(keys, max, wait, ct).ConfigureAwait(false)
                    ?? throw new GatewayThrottledException(2);
        return [lease];
    }

    private static void ReleaseLeases(List<IDisposable>? leases)
    {
        if (leases == null)
        {
            return;
        }

        foreach (var lease in leases)
        {
            lease.Dispose();
        }
    }

    private static int? DbErrorNumber(DbException ex) => ex.GetType().GetProperty("Number")?.GetValue(ex) as int?;

    private static bool HasAnyRole(ClaimsPrincipal user, IReadOnlyList<string> roles)
    {
        var claimRoles = user.GetUserRoles();
        return roles.Any(r => !string.IsNullOrWhiteSpace(r) && (user.IsInRole(r) || claimRoles.Contains(r)));
    }

    private const string InvalidLimitMessage = "Invalid 'limit'.";

    private Dictionary<string, object?> ValidateInputs(ProcedureDefinition definition, IReadOnlyDictionary<string, object?>? rawInputs, out int? requestedLimit)
    {
        // The reserved key 'limit' (any case) is taken out before the unknown-parameter check: it never reaches the parameter
        // values, the parameter hashes, the SQL call or SESSION_CONTEXT.
        var inputs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        object? limitRaw = null;
        int limitKeys = 0;
        if (rawInputs != null)
        {
            foreach (var (key, value) in rawInputs)
            {
                if (string.Equals(key, "limit", StringComparison.OrdinalIgnoreCase))
                {
                    limitKeys++;
                    limitRaw = value;
                }
                else
                {
                    // Keys that differ only by case (possible in a case-sensitive input map) are ambiguous: fail closed instead of
                    // silently keeping the last one. Fixed text, no key or value echo.
                    if (!inputs.TryAdd(key, value))
                    {
                        throw new ArgumentException("Duplicate input parameter.");
                    }
                }
            }
        }

        // Several spellings of the key in a case-sensitive input map are ambiguous: fail closed.
        requestedLimit = limitKeys > 1 ? throw new ArgumentException(InvalidLimitMessage) : ParseLimit(limitRaw, _options.Value.SqlEndpoints.Procedures.MaxRows);
        var declared = definition.Parameters.ToDictionary(p => p.Name, StringComparer.OrdinalIgnoreCase);

        foreach (var key in inputs.Keys)
        {
            if (!declared.ContainsKey(key))
            {
                throw new ArgumentException($"Unknown parameter '{key}'.", key);
            }
        }

        int maxString = _options.Value.SqlEndpoints.Procedures.MaxStringParameterLength;
        var values = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);

        foreach (var p in definition.Parameters)
        {
            if (!inputs.TryGetValue(p.Name, out var provided) || provided == null)
            {
                if (p.IsRequired)
                {
                    throw new ArgumentException($"Missing required parameter '{p.Name}'.", p.Name);
                }

                continue;
            }

            var coerced = Coerce(provided, p);
            if (coerced is string s && s.Length > (p.MaxLength ?? maxString))
            {
                throw new ArgumentException($"Parameter '{p.Name}' exceeds the maximum length of {p.MaxLength ?? maxString}.", p.Name);
            }

            values[p.Name] = coerced;
        }

        return values;
    }

    /// <summary>
    /// Parses the reserved <c>limit</c> input: a JSON integer or a digit string. Null / JSON null is absent, everything else that is
    /// not a plain positive integer is a 400 with a constant text (the value is never echoed); above <paramref name="maxRows"/> or
    /// beyond <see cref="int"/> range it clamps to <paramref name="maxRows"/>.
    /// </summary>
    private static int? ParseLimit(object? raw, int maxRows)
    {
        string? digits;
        switch (raw)
        {
            case null:
                return null;
            case JsonElement { ValueKind: JsonValueKind.Null }:
                return null;
            case JsonElement { ValueKind: JsonValueKind.Number } number:
                digits = number.GetRawText();
                break;
            case JsonElement { ValueKind: JsonValueKind.String } text:
                digits = text.GetString();
                break;
            case JsonElement:
                throw new ArgumentException(InvalidLimitMessage);
            case string str:
                digits = str;
                break;
            case int or long or short or byte or uint or ushort:
                long numeric = Convert.ToInt64(raw, CultureInfo.InvariantCulture);
                return numeric < 1 ? throw new ArgumentException(InvalidLimitMessage) : (int)Math.Min(numeric, maxRows);
            default:
                throw new ArgumentException(InvalidLimitMessage);
        }

        if (string.IsNullOrEmpty(digits) || !digits.All(static c => c is >= '0' and <= '9'))
        {
            throw new ArgumentException(InvalidLimitMessage);
        }

        string trimmed = digits.TrimStart('0');
        if (trimmed.Length == 0)
        {
            throw new ArgumentException(InvalidLimitMessage); // zero
        }

        // More than 9 digits cannot be a valid in-range value below MaxRows (hard cap 100000): clamp without parsing.
        return trimmed.Length > 9 ? maxRows : Math.Min(int.Parse(trimmed, CultureInfo.InvariantCulture), maxRows);
    }

    private static object Coerce(object value, ProcedureParameter p)
    {
        if (p.ClrType.IsInstanceOfType(value))
        {
            return value;
        }

        string s = value is JsonElement je ? (je.ValueKind == JsonValueKind.String ? je.GetString() ?? string.Empty : je.GetRawText()) : value.ToString() ?? string.Empty;
        try
        {
            if (p.ClrType == typeof(string)) return s;
            if (p.ClrType == typeof(int)) return int.Parse(s, CultureInfo.InvariantCulture);
            if (p.ClrType == typeof(long)) return long.Parse(s, CultureInfo.InvariantCulture);
            if (p.ClrType == typeof(short)) return short.Parse(s, CultureInfo.InvariantCulture);
            if (p.ClrType == typeof(byte)) return byte.Parse(s, CultureInfo.InvariantCulture);
            if (p.ClrType == typeof(decimal)) return decimal.Parse(s, CultureInfo.InvariantCulture);
            if (p.ClrType == typeof(double)) return double.Parse(s, CultureInfo.InvariantCulture);
            if (p.ClrType == typeof(float)) return float.Parse(s, CultureInfo.InvariantCulture);
            if (p.ClrType == typeof(bool)) return bool.Parse(s);
            if (p.ClrType == typeof(Guid)) return Guid.Parse(s);
            if (p.ClrType == typeof(DateTime)) return DateTime.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
            if (p.ClrType == typeof(DateTimeOffset)) return DateTimeOffset.Parse(s, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is FormatException or OverflowException)
        {
            throw new ArgumentException($"Parameter '{p.Name}' cannot be converted to {p.SqlType}.", p.Name, ex);
        }

        throw new ArgumentException($"Parameter '{p.Name}' has an unsupported type.", p.Name);
    }

    /// <summary>
    /// Returns null if access is denied. Consent row filters cannot be pushed into a procedure and are not applied
    /// in memory (differs from SQL semantics, review E-6); such a consent therefore denies the call (fail-closed),
    /// unless <paramref name="allowRowFilter"/> is set: the result table's filter is then enforced by a database key
    /// match after the call (<see cref="ApplyRowScopeAsync"/>).
    /// </summary>
    internal Task<TableDecision?> EvaluateTableAsync(
        string catalogDomain,
        string tableKey,
        ClaimsPrincipal user,
        Sid userSid,
        TenantId tenantId,
        bool consentBypassed,
        bool allowRowFilter,
        CancellationToken ct,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables = null)
    {
        if (!TableIdentifier.TryParse(catalogDomain + "." + tableKey, out var tableId) &&
            !TableIdentifier.TryParse(tableKey, out tableId))
        {
            return Task.FromResult<TableDecision?>(null);
        }

        return EvaluateTableAsync(tableId, user, userSid, tenantId, consentBypassed, allowRowFilter, ct, knownTables);
    }

    internal async Task<TableDecision?> EvaluateTableAsync(
        TableIdentifier tableId,
        ClaimsPrincipal user,
        Sid userSid,
        TenantId tenantId,
        bool consentBypassed,
        bool allowRowFilter,
        CancellationToken ct,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables = null)
    {
        bool placeholder = IsPlaceholder(tableId);
        TableMetadata? meta;
        if (knownTables is not null && knownTables.TryGetValue(tableId, out var known))
        {
            meta = known;
        }
        else if (placeholder && knownTables is { Count: > 0 })
        {
            // Snapshot mode: a real table is served from the snapshot without a repository read, so the placeholder skips it too.
            meta = null;
        }
        else if (_tableRepository is not null)
        {
            meta = await _tableRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
        }
        else
        {
            return null;
        }

        if (placeholder)
        {
            // Unknown-name placeholder: the decision point always evaluates the fixed descriptor (never a catalog entry under
            // the reserved name) so that consent and grant reads happen as for an existing table.
            meta = PlaceholderMetadata;
        }

        if (meta == null || meta.Columns.Count == 0 || !meta.Table.IsActive)
        {
            return null;
        }

        // Architecture 1: the shared access decision of the decision point. Row filters cannot be pushed into a procedure:
        // they deny the call unless the result table's filter is enforced by the row scope after the call.
        var secContext = Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(user, tenantId, clientIp: ResolveClientIp(user));
        var req = new Autheris.Application.Policy.Pdp.AccessRequest(
            secContext,
            meta,
            Autheris.Application.Policy.Pdp.AccessOperation.Execute,
            Autheris.Application.Policy.Pdp.AccessTransport.Procedure);
        var decision = await _accessDecisionPoint!.DecideAsync(req, ct).ConfigureAwait(false);

        // The placeholder is never visible, whatever the decision point answered.
        if (placeholder || !decision.IsAllowed || (!allowRowFilter && !string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql)))
        {
            return null;
        }

        // null (not computable) lifts nothing.
        var sensitivityOnlyMasked = ComputeSensitivityOnlyMask(decision, meta);

        return (decision, meta, sensitivityOnlyMasked);
    }

    /// <summary>
    /// Columns whose <see cref="ColumnAccessLevel.Mask"/> comes from catalog sensitivity only: no explicit base or scope-specific
    /// column rule exists and the consent allows the columns unconstrained. Only these may be lifted by <c>cleared_columns</c>.
    /// </summary>
    private static HashSet<string>? ComputeSensitivityOnlyMask(TableAccessDecision decision, TableMetadata meta)
    {
        try
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // a caller holding a restricted scope never gets a contract lift: such a column carries no rule, so it
            // can never carry the scope-specific Clear the restriction asks for. This set is the single source of every procedure lift.
            if (decision.ScopeClearance is not null)
            {
                return set;
            }

            foreach (var column in meta.Columns)
            {
                if (decision.ColumnAccess.ContainsKey(column.ColumnName))
                {
                    continue;
                }

                if (decision.HasUnconstrainedColumnAllow &&
                    decision.GetEffectiveColumnAccess(column.ColumnName, meta) == ColumnAccessLevel.Mask)
                {
                    set.Add(column.ColumnName);
                }
            }

            return set;
        }
        catch (Exception ex) when (ex is ArgumentException or NullReferenceException or InvalidOperationException or KeyNotFoundException)
        {
            return null;
        }
    }

    /// <summary>
    /// With catalog validation the database reports the source of every result column (D-2): a key column must come from
    /// the same column of the result table, otherwise the match would select unrelated rows. Declared mode has no source
    /// information; there the declaration is trusted (documented residual risk).
    /// </summary>
    private static bool IsKeyFromResultTable(
        string resultColumn,
        string tableColumn,
        TableMetadata meta,
        IReadOnlyDictionary<string, ResultColumnSource>? resultColumnSources)
    {
        if (resultColumnSources == null)
        {
            return true;
        }

        var source = resultColumnSources
            .FirstOrDefault(kv => string.Equals(kv.Key, resultColumn, StringComparison.OrdinalIgnoreCase)).Value;
        return source?.Table != null && source.Column != null &&
               string.Equals(source.Schema, meta.Identifier.Schema, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(source.Table, meta.Identifier.TableName, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(source.Column, tableColumn, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsResultTable(ProcedureDefinition definition, string key) =>
        definition.ResultTable != null && string.Equals(key, definition.ResultTable, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// the single predicate for "a row filter is active on the result table". The invoker budget and the
    /// row scope branch both use it.
    /// </summary>
    private static bool IsRowScoped(ProcedureDefinition definition, Dictionary<string, TableDecision> decisions, out TableDecision resultDecision)
    {
        resultDecision = default;
        return !IsProduct(definition) &&
               definition.ResultTable != null &&
               decisions.TryGetValue(definition.ResultTable, out resultDecision) &&
               !string.IsNullOrWhiteSpace(resultDecision.Decision.CombinedRowFilterSql);
    }

    /// <summary>
    /// Removes the rows of the procedure result whose key (<see cref="ProcedureDefinition.RowScopeKey"/>) the consent row
    /// filter of the result table does not allow. Fail-closed: a missing key column, a key column the caller may not use
    /// in a filter, or a failing lookup denies the call; rows with a NULL key part are removed.
    /// </summary>
    private async Task<RawProcedureResult> ApplyRowScopeAsync(
        ProcedureDefinition definition,
        RawProcedureResult raw,
        TableAccessDecision decision,
        TableMetadata meta,
        IReadOnlyDictionary<string, ResultColumnSource>? resultColumnSources,
        ProcedureSecurityContext security,
        TenantId tenantId,
        Sid userSid,
        string traceId,
        CancellationToken ct)
    {
        var keyColumns = definition.RowScopeKey;
        var tableColumnNames = definition.RowScopeKeyTable.Count == keyColumns.Count ? definition.RowScopeKeyTable : keyColumns;
        var indexes = new int[keyColumns.Count];
        bool usable = _rowScope != null && keyColumns.Count > 0;
        for (int k = 0; usable && k < keyColumns.Count; k++)
        {
            indexes[k] = raw.Columns.ToList().FindIndex(c => string.Equals(c, keyColumns[k], StringComparison.OrdinalIgnoreCase));
            var column = meta.GetColumn(tableColumnNames[k]);
            // Filtering on a column that is not effectively Clear would leak it through the match (side channel).
            usable = indexes[k] >= 0 && column != null &&
                     decision.GetEffectiveColumnAccess(column.ColumnName, meta) == ColumnAccessLevel.Clear &&
                     IsKeyFromResultTable(keyColumns[k], column.ColumnName, meta, resultColumnSources);
        }

        if (!usable)
        {
            await AuditAsync("PROCEDURE_DENIED", "DENY", definition, tenantId, userSid, new { reason = "row-scope-key" }, traceId, ct).ConfigureAwait(false);
            throw new ProcedureUnavailableException(UnavailableMessage);
        }

        var tableKeyColumns = tableColumnNames.Select(k => meta.GetColumn(k)!.ColumnName).ToList();
        var candidates = raw.Rows.Select(r => indexes.Select(i => r[i]).ToArray()).ToList();

        IReadOnlySet<string> allowed;
        try
        {
            allowed = await _rowScope!.GetAllowedKeysAsync(definition, meta, decision, tableKeyColumns, candidates, security, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger?.LogError(
                "Row scope lookup for procedure endpoint '{Endpoint}' failed with {ExceptionType} (trace {TraceId}).",
                definition.Name, ex.GetType().Name, traceId);
            await AuditAsync("PROCEDURE_FAILED", "DENY", definition, tenantId, userSid, new { reason = "row-scope-" + ex.GetType().Name }, traceId, ct).ConfigureAwait(false);
            throw new ProcedureUnavailableException(UnavailableMessage);
        }

        var kept = new List<object?[]>(raw.Rows.Count);
        for (int r = 0; r < raw.Rows.Count; r++)
        {
            string? key = RowScopeKeys.Normalize(candidates[r]);
            if (key != null && allowed.Contains(key))
            {
                kept.Add(raw.Rows[r]);
            }
        }

        return new RawProcedureResult(raw.Columns, kept, raw.MoreRowsAvailable, raw.ColumnDescriptions);
    }

    private static Dictionary<string, string> HashParameters(IReadOnlyDictionary<string, object?> values)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in values)
        {
            string text = Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty;
            result[key] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];
        }

        return result;
    }

    private Task AuditAsync(
        string eventType,
        string decision,
        ProcedureDefinition definition,
        TenantId tenantId,
        Sid actor,
        object details,
        string traceId,
        CancellationToken ct) =>
        AuditAsync(eventType, decision, definition.ProcedureName, tenantId, actor, details, traceId, ct);

    private async Task AuditAsync(
        string eventType,
        string decision,
        string target,
        TenantId tenantId,
        Sid actor,
        object details,
        string traceId,
        CancellationToken ct)
    {
        await Autheris.Application.Policy.GovernedQueryStages.WriteAsync(
            _auditWriter,
            Autheris.Application.Policy.GovernedQueryStages.BuildEntry(
                eventType,
                tenantId,
                actor,
                target,
                allowed: string.Equals(decision, "ALLOW", StringComparison.Ordinal),
                details,
                traceId: traceId),
            Autheris.Application.Policy.AuditTier.Required,
            ct).ConfigureAwait(false);
    }

    // SEC (Low): no fallback to the caller-influenced token "ip" claim; unknown client -> IPAddress.None (fail closed).
    /// <summary>
    /// Virtual filters also apply with the consent bypass (decision 1), including this path without consent services
    /// where <c>TableAccessPolicy</c> is not used.
    /// </summary>
    private async Task<TableAccessDecision> WithVirtualFiltersAsync(
        TableAccessDecision decision, ClaimsPrincipal user, Sid userSid, TenantId tenantId, TableMetadata meta, CancellationToken ct)
    {
        var mandatory = await (_mandatoryFilters ?? Autheris.Application.VirtualFilters.NullMandatoryRowFilterResolver.Instance).ResolveAsync(
            new Autheris.Application.VirtualFilters.MandatoryFilterQuery(userSid, user.GetGroupSids(), user.GetUserRoles(), tenantId, meta, FilterObjectKinds.ProcedureResult),
            ct).ConfigureAwait(false);
        if (mandatory.IsDenied)
        {
            return TableAccessDecision.Denied(decision.Table, mandatory.DenyReason ?? "Denied by virtual filters.");
        }

        if (mandatory.CallerAttributesTextConstant)
        {
            // 129 (BC-129-05, F-4): this consent bypass path is text only; the text of a caller attribute filter is a constant, so the table is denied.
            return TableAccessDecision.Denied(decision.Table, "Denied by virtual filters.");
        }

        return mandatory.PredicateSql != null ? decision.WithMandatoryPredicate(mandatory.PredicateSql, mandatory.AppliedFilters, mandatory.AppliedBindings) : decision;
    }

    private System.Net.IPAddress ResolveClientIp(ClaimsPrincipal user)
    {
        return _clientIpResolver?.ResolveClientIp() ?? System.Net.IPAddress.None;
    }
}

/// <summary>Result of the visibility stage; <see cref="Reason"/> is for the server-side audit only.</summary>
internal sealed record ProcedureVisibility(bool Visible, string Reason, Dictionary<string, TableDecision> Decisions, Autheris.Domain.Model.DataProduct? Product = null)
{
    public static ProcedureVisibility Hidden(string reason) => new(false, reason, new Dictionary<string, TableDecision>(StringComparer.OrdinalIgnoreCase));
}
