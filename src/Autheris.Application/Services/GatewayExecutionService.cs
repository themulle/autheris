using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Tenancy;
using Autheris.Domain.Tenancy;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Autheris.Application.Services;

public sealed partial class GatewayExecutionService : IGatewayExecutionService, ITableAccessResolver
{
    private readonly ITableMetadataRepository _metadataRepository;
    private readonly IConsentRepository _consentRepository;
    private readonly Autheris.Application.Audit.IAuditWriter _auditWriter;
    private readonly IConsentResolutionService _resolutionService;
    private readonly IConsentCacheService _cacheService;
    private readonly IColumnMaskingProvider _maskingProvider;
    private readonly GatewayOptions? _options;
    private readonly ITrafficDrainController? _drainController;
    private readonly IEnumerable<IDataSourceExecutor>? _dataSourceExecutors;
    private readonly IClientIpResolver? _clientIpResolver;
    private readonly Autheris.Application.DataSources.Connectors.IAutherisConnectorRegistry? _connectorRegistry;
    private readonly ITableReadConcurrencyGate? _concurrencyGate;
    private readonly Autheris.Application.Usage.IUsageRecorder? _usageRecorder;
    private readonly Autheris.Application.DataSources.IDataSourceTransportGate _transportGate;
    private readonly Autheris.Application.Policy.Pdp.IAccessDecisionPoint _accessDecisionPoint;
    private readonly Autheris.Application.Security.IHitLStepUpEnforcer? _hitlStepUpEnforcer;

    /// <summary>O10: Retry-After for a throttled read; the typical duration of a slow read is the query timeout.</summary>
    private const int ThrottledRetryAfterSeconds = 2;

    [ActivatorUtilitiesConstructor]
    public GatewayExecutionService(
        ITableMetadataRepository metadataRepository,
        IConsentRepository consentRepository,
        IAuditLogRepository auditLogRepository,
        IConsentResolutionService resolutionService,
        IConsentCacheService cacheService,
        IColumnMaskingProvider maskingProvider,
        IOptions<GatewayOptions>? options = null,
        ITrafficDrainController? drainController = null,
        IEnumerable<IDataSourceExecutor>? dataSourceExecutors = null,
        IClientIpResolver? clientIpResolver = null,
        Autheris.Application.DataSources.Connectors.IAutherisConnectorRegistry? connectorRegistry = null,
        ITableReadConcurrencyGate? concurrencyGate = null,
        Autheris.Application.VirtualFilters.IMandatoryRowFilterResolver? mandatoryFilters = null,
        Autheris.Application.Governance.Contracts.ISchemaContractManager? contractManager = null,
        IAccessProfileRepository? accessProfileRepository = null,
        Microsoft.Extensions.Caching.Memory.IMemoryCache? memoryCache = null,
        TypedPolicySources? typedPolicies = null,
        Autheris.Application.Audit.IAuditWriter? auditWriter = null,
        Autheris.Application.Usage.IUsageRecorder? usageRecorder = null,
        Autheris.Application.DataSources.IDataSourceTransportGate? transportGate = null,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint? accessDecisionPoint = null,
        Microsoft.Extensions.DependencyInjection.IServiceProviderIsService? servicePresence = null,
        Autheris.Application.Security.IHitLStepUpEnforcer? hitlStepUpEnforcer = null)
    {
        _hitlStepUpEnforcer = hitlStepUpEnforcer;
        _accessDecisionPoint = accessDecisionPoint ?? Autheris.Application.Policy.Pdp.AccessDecisionPointFallback.CreateOrThrow(
            servicePresence,
            nameof(GatewayExecutionService),
            () => new Autheris.Application.Policy.Pdp.AccessDecisionPoint(
                options ?? Microsoft.Extensions.Options.Options.Create(new GatewayOptions()),
                resolutionService,
                consentRepository,
                cacheService,
                clientIpResolver,
                mandatoryFilters,
                contractManager,
                accessProfileRepository,
                memoryCache,
                accessProfileCache: null,
                typedPolicies,
                auditWriter: auditWriter));
        // Issue #447 no gate means deny, never pass-through.
        _transportGate = transportGate ?? Autheris.Application.DataSources.TransportGateFallback.Current;
        _usageRecorder = usageRecorder;
        _typedPolicies = typedPolicies;
        _accessProfileRepository = accessProfileRepository;
        _memoryCache = memoryCache;
        _contractManager = contractManager;
        _mandatoryFilters = mandatoryFilters;
        _metadataRepository = metadataRepository;
        _consentRepository = consentRepository;
        // all audit writes go through the writer; direct construction (tests) wraps the repository.
        _auditWriter = auditWriter ?? new Autheris.Application.Audit.AuditWriter(auditLogRepository, Microsoft.Extensions.Logging.Abstractions.NullLogger<Autheris.Application.Audit.AuditWriter>.Instance);
        _resolutionService = resolutionService;
        _cacheService = cacheService;
        _maskingProvider = maskingProvider;
        _options = options?.Value;
        _drainController = drainController;
        _dataSourceExecutors = dataSourceExecutors ?? Array.Empty<IDataSourceExecutor>();
        _clientIpResolver = clientIpResolver;
        _connectorRegistry = connectorRegistry;
        _concurrencyGate = concurrencyGate;
    }

    internal Autheris.Application.Policy.Pdp.IAccessDecisionPoint AccessDecisionPoint => _accessDecisionPoint;

    public GatewayExecutionService(
        IGovernanceRepository repository,
        IConsentResolutionService resolutionService,
        IConsentCacheService cacheService,
        IColumnMaskingProvider maskingProvider,
        IOptions<GatewayOptions>? options = null,
        ITrafficDrainController? drainController = null,
        IEnumerable<IDataSourceExecutor>? dataSourceExecutors = null)
        : this(repository, repository, repository, resolutionService, cacheService, maskingProvider, options, drainController, dataSourceExecutors)
    {
    }

    public Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)> ExecuteTableQueryAsync(
        ClaimsPrincipal? principal,
        TableIdentifier table,
        int? first = null,
        int? after = null,
        CancellationToken ct = default)
        => ExecuteTableQueryAsync(principal, table, first, after, null, null, null, ct);

    public Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)> ExecuteTableQueryAsync(
        ClaimsPrincipal? principal,
        TableIdentifier table,
        int? first,
        int? after,
        IReadOnlyDictionary<string, object?>? queryArguments,
        IReadOnlyList<string>? requestedFields = null,
        CancellationToken ct = default)
        => ExecuteTableQueryAsync(principal, table, first, after, queryArguments, requestedFields, null, ct);

    public async Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)> ExecuteTableQueryAsync(
        ClaimsPrincipal? principal,
        TableIdentifier table,
        int? first,
        int? after,
        IReadOnlyDictionary<string, object?>? queryArguments,
        IReadOnlyList<string>? requestedFields,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        CancellationToken ct = default)
    {
        var page = await ExecutePageCoreAsync(principal, table, first, after, queryArguments, requestedFields, requestHeaders, orderBy: null, filter: null, countTotal: false, requireTotalCount: false, ct)
            .ConfigureAwait(false);
        return (page.Rows, page.Decision);
    }

    public Task<TableQueryPage> ExecuteTablePageAsync(
        ClaimsPrincipal? principal,
        TableIdentifier table,
        TablePageRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return ExecutePageCoreAsync(
            principal, table, request.First, request.After, queryArguments: request.QueryArguments, request.RequestedFields, request.RequestHeaders,
            request.OrderBy, request.Filter, request.IncludeTotalCount, request.RequireTotalCount, ct, request.IncludeProbeRow);
    }

    private async Task<TableQueryPage> ExecutePageCoreAsync(
        ClaimsPrincipal? principal,
        TableIdentifier table,
        int? first,
        int? after,
        IReadOnlyDictionary<string, object?>? queryArguments,
        IReadOnlyList<string>? requestedFields,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        IReadOnlyList<TableOrderBy>? orderBy,
        TableFilterClause? filter,
        bool countTotal,
        bool requireTotalCount,
        CancellationToken ct,
        bool includeProbeRow = false)
    {
        // GQL-03: bound the offset for every caller (negative values are invalid SQL, huge ones force deep OFFSET scans).
        var maxOffset = _options?.GraphQL?.MaxAllowedOffset >= 0 ? _options.GraphQL.MaxAllowedOffset : 10_000;
        if (after is < 0 || after > maxOffset)
        {
            throw new GatewayInvalidQueryException($"Offset must be between 0 and {maxOffset}.", "INVALID_OFFSET");
        }

        using var _ = _drainController?.TrackQuery();
        var resolved = await ResolveTableAccessAsync(principal, table, requestedFields, requestHeaders, ct);
        principal = resolved.Principal;
        var metadata = resolved.Metadata;
        var decision = resolved.Decision;
        var tenantId = resolved.Tenant;
        var userSid = resolved.UserSid;

        // Audit evaluation (F-OPS-02: W3C Trace Correlation)
        var traceId = Autheris.Application.Common.TraceContextResolver.GetCurrentTraceId();

        // Enforce Access
        if (!decision.IsAllowed)
        {
            await GovernedQueryStages.RecordTableReadAsync(
                _auditWriter, tenantId, userSid, table, allowed: false,
                GovernedQueryStages.DecisionDetails(decision), ct,
                usageRecorder: _usageRecorder,
                dataSource: metadata.Table.SourceName).ConfigureAwait(false);

            throw new GatewayForbiddenException($"Access to table '{table}' denied: {string.Join("; ", decision.DeniedReasons)}");
        }

        if (_hitlStepUpEnforcer is not null)
        {
            string? suppliedHeaderTicket = null;
            if (requestHeaders != null)
            {
                foreach (var kv in requestHeaders)
                {
                    if (string.Equals(kv.Key, Autheris.Application.Security.HitLStepUpTicketContext.TicketHeaderName, StringComparison.OrdinalIgnoreCase) &&
                        kv.Value.Length > 0 && !string.IsNullOrWhiteSpace(kv.Value[0]))
                    {
                        suppliedHeaderTicket = Autheris.Application.Security.HitLStepUpTicketContext.NormalizeTicketId(kv.Value[0]);
                        break;
                    }
                }
            }

            var payload = BuildTableStepUpPayload(table, requestedFields, filter, orderBy, first, after, countTotal, queryArguments);
            await _hitlStepUpEnforcer.EnforceAsync(
                new Autheris.Application.Security.HitLStepUpRequest(
                    Surface: "http:table",
                    Principal: principal,
                    TenantId: tenantId.Value,
                    RequesterSid: userSid.Value,
                    Tables: [new Autheris.Application.Security.HitLStepUpTableTarget(table, decision, metadata)],
                    SuppliedTicketId: suppliedHeaderTicket,
                    CanonicalPayload: payload),
                ct).ConfigureAwait(false);
        }

        // Issue #447 C3 (08): after the principal and access decision, before any executor, connector, cache or ALLOW audit record.
        await _transportGate.EnsureCatalogSourceAsync(
            Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(metadata), ct).ConfigureAwait(false);

        // Generate/Fetch query result via IDataSourceExecutor (SQL, Declarative HTTP, or Plugin)
        bool hasScope = Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.TryGetCurrent(out var scopeLease);
        using var scopeLinkedCts = hasScope && scopeLease.CancellationToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(ct, scopeLease.CancellationToken)
            : null;
        if (scopeLinkedCts is not null)
        {
            ct = scopeLinkedCts.Token;
        }

        var maxRows = _options?.GraphQL?.MaxResponseRows > 0 ? _options.GraphQL.MaxResponseRows : 1000;
        if (hasScope && scopeLease.MaxResultRows is > 0)
        {
            var clampedMax = scopeLease.ClampRows(maxRows);
            maxRows = includeProbeRow ? (int)Math.Min((long)clampedMax + 1, int.MaxValue) : clampedMax;
        }
        var rowLimit = Math.Clamp(first ?? 50, 1, maxRows);

        var execArgs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (queryArguments != null)
        {
            foreach (var (k, v) in queryArguments)
            {
                execArgs[k] = v;
            }
        }

        // Zero-Trust: Never request columns that are already denied by consent policy
        var authorizedColumns = metadata.Columns
            .Where(c => decision.GetColumnAccess(c.ColumnName) != ColumnAccessLevel.Deny)
            .Select(c => c.ColumnName)
            .ToList();

        // O1/O2/O13: requested columns are validated, never dropped silently (a dropped column used to widen the
        // projection to all columns). Unknown and denied columns are rejected with the same message.
        var effectiveRequestedFields = new List<string>(0);
        var pageItems = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (includeProbeRow)
        {
            pageItems["AllowScopeProbeRow"] = true;
        }
        IDataSourceExecutor? executor;
        try
        {
            executor = _dataSourceExecutors?.FirstOrDefault(e => e.SupportedType == metadata.Table.DataSourceType);
            if (executor == null)
            {
                throw new GatewayNotImplementedException($"No executor is registered for DataSourceType '{metadata.Table.DataSourceType}'.");
            }

            effectiveRequestedFields = (requestedFields != null && requestedFields.Count > 0)
                ? await ResolveRequestedFieldsAsync(requestedFields, metadata, decision, authorizedColumns, tenantId, userSid, table, traceId, ct).ConfigureAwait(false)
                : authorizedColumns;

            // 4a.3 / 2.1: ordering, filtering and counting are pushed into the SQL statement; other data sources cannot do it (never ignored).
            if (orderBy is { Count: > 0 } || (countTotal && requireTotalCount) || filter != null)
            {
                if (metadata.Table.DataSourceType != DataSourceType.Sql)
                {
                    throw new GatewayNotImplementedException("Filtering, ordering and counting are only supported for SQL data sources.");
                }

                if (orderBy is { Count: > 0 })
                {
                    pageItems[TableQueryItems.OrderBy] = ValidateOrderBy(orderBy, metadata, decision);
                }

                if (filter != null)
                {
                    ValidateFilter(filter, metadata, decision);
                    pageItems[TableQueryItems.Filter] = filter;
                }
            }

            if (countTotal && metadata.Table.DataSourceType == DataSourceType.Sql)
            {
                pageItems[TableQueryItems.CountTotal] = true;
            }
        }
        catch (Exception ex)
        {
            // SR15-32: Validation/preparation failures are audited as DENY with predicate details
            var failureDetails = GovernedQueryStages.WithQueryShape(GovernedQueryStages.DecisionDetails(decision), filter, orderBy);
            failureDetails["is_allowed"] = false;
            failureDetails["reasons"] = new[] { ex.Message };
            await GovernedQueryStages.RecordTableReadAsync(
                _auditWriter, tenantId, userSid, table, allowed: false, failureDetails, ct,
                usageRecorder: _usageRecorder,
                dataSource: metadata.Table.SourceName).ConfigureAwait(false);
            throw;
        }

        // SR15-32: ALLOW audit is recorded only after successful validation of all query parameters
        await GovernedQueryStages.RecordTableReadAsync(
            _auditWriter, tenantId, userSid, table, allowed: true,
            GovernedQueryStages.WithQueryShape(GovernedQueryStages.DecisionDetails(decision), filter, orderBy), ct,
            grants: decision.Grants).ConfigureAwait(false);

        // O10: bound concurrent reads of the same table by the same user (each slow read holds a database worker).
        var maxConcurrentReads = _options?.DataSources?.MaxConcurrentReadsPerUserAndTable ?? 0;
        using var readLease = await AcquireReadLeaseAsync(tenantId, userSid, table, maxConcurrentReads, metadata.Table.SourceName, ct).ConfigureAwait(false);

        IReadOnlyList<IReadOnlyDictionary<string, object?>> rawRows;
        bool rlsPushdownAlreadyOccurred = false;
        bool inDbMaskingAlreadyOccurred = false;
        var mayAttest = Autheris.Domain.Connectors.ConnectorSecurityAttestation.MayAttest(metadata);
        Autheris.Application.Usage.SourceExecutionStats sourceStats = default;

        Autheris.Application.DataSources.Connectors.IAutherisConnector? connector = null;
        bool canUseConnector = _connectorRegistry != null &&
            _connectorRegistry.TryGetConnectorForTable(table, out connector) &&
            connector != null &&
            (metadata.DataSourceType == DataSourceType.Sql ||
             (!string.Equals(connector.ConnectorId, "default-sql", StringComparison.OrdinalIgnoreCase) &&
              !string.Equals(connector.ConnectorId, "sql", StringComparison.OrdinalIgnoreCase)));

        if (canUseConnector && connector != null)
        {
            var session = new Autheris.Domain.Connectors.ConnectorSessionContext(
                Principal: principal,
                Tenant: tenantId,
                AccessDecision: decision,
                ProjectedColumns: effectiveRequestedFields,
                Arguments: execArgs,
                PushdownFilterSql: decision.CombinedRowFilterSql,
                Limit: rowLimit,
                Offset: after ?? 0,
                RequestHeaders: requestHeaders,
                Items: pageItems);
            // a connector that opens its own scope copies the caller's ingress from here.
            session.Items[Autheris.Application.DataSources.IngressTransportContext.SessionItemKey] = _transportGate.Ingress;

            rawRows = await Autheris.Application.DataSources.Connectors.GovernedConnectorReader.ReadRawAsync(connector, session, metadata, maxRows: null, ct).ConfigureAwait(false);

            var attestation = mayAttest ? session.Attestation : default;
            rlsPushdownAlreadyOccurred = attestation.RlsPushdownExecuted;
            inDbMaskingAlreadyOccurred = attestation.InDbColumnMaskingExecuted;
            if (session.Items.TryGetValue(Autheris.Application.Usage.ISourceExecutionStatsProvider.ItemKey, out var s1) && s1 is Autheris.Application.Usage.SourceExecutionStats st1)
            {
                sourceStats = st1;
            }
        }
        else
        {
            var execContext = new DataSourceExecutionContext(
                SourceName: metadata.Table.SourceName,
                Metadata: metadata,
                Principal: principal,
                AccessDecision: decision,
                Arguments: execArgs,
                RequestedFields: effectiveRequestedFields,
                RequestHeaders: requestHeaders,
                Limit: rowLimit,
                Offset: after ?? 0,
                Tenant: tenantId,
                Items: pageItems
            );

            // CR-10 (D-12): a declarative HTTP table cannot evaluate the row filter nor attest a pushdown. When the filter carries
            // a Virtual Filter predicate this channel (OData, REST, GraphQL) does not federate, so it is denied here, before
            // the upstream is called, not after unauthorized rows were fetched into gateway memory.
            if (metadata.DataSourceType == DataSourceType.HttpDeclarative && !string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql))
            {
                EnsureInMemoryFilterIsEnforceable(decision);
            }

            rawRows = await executor.ExecuteAsync(execContext, ct);

            var attestation = mayAttest ? execContext.Attestation : default;
            rlsPushdownAlreadyOccurred = attestation.RlsPushdownExecuted;
            inDbMaskingAlreadyOccurred = attestation.InDbColumnMaskingExecuted;
            if (execContext.Items.TryGetValue(Autheris.Application.Usage.ISourceExecutionStatsProvider.ItemKey, out var s2) && s2 is Autheris.Application.Usage.SourceExecutionStats st2)
            {
                sourceStats = st2;
            }
        }

        // Architecture 2: row filter (unless pushed down), masking exactly once and the response byte cap are the
        // same steps for connector and executor rows, and for every other connector caller (OLAP).
        var maxBytes = _options?.GraphQL?.MaxResponseBytes > 0 ? _options.GraphQL.MaxResponseBytes : 10 * 1024 * 1024;
        var processedRows = Autheris.Application.DataSources.Connectors.GovernedConnectorReader.Apply(
            rawRows,
            metadata,
            decision,
            tenantId.Value,
            rlsPushdownAlreadyOccurred,
            inDbMaskingAlreadyOccurred,
            new Autheris.Application.DataSources.Connectors.GovernedRowPolicy(
                _maskingProvider,
                _options?.DataMasking?.HmacKeyId,
                MaskingDisabled: _options?.IsColumnMaskingDisabled == true,
                MaxBytes: maxBytes,
                RequestedColumns: (requestedFields != null && requestedFields.Count > 0) ? effectiveRequestedFields : null));

        _usageRecorder?.Record(
            new Autheris.Application.Usage.UsageFact(
                metadata.Identifier,
                metadata.Table.SourceName ?? string.Empty,
                Autheris.Application.Usage.UsageOutcome.Allow,
                processedRows.Count,
                RowsMeasured: true,
                AnalysisCost: 0,
                Grants: GovernedQueryStages.ToGrantRefs(decision),
                Source: sourceStats),
            tenantId,
            userSid);

        // Issue #94: the transport must not offer a continuation when no deterministic order was possible.
        var unordered = pageItems.TryGetValue(TableQueryItems.Ordering, out var orderingKind) &&
            string.Equals(orderingKind as string, nameof(Autheris.Application.DataSources.Services.DefaultOrderingKind.None), StringComparison.Ordinal);

        long? totalCount = null;
        if (countTotal)
        {
            // The count is only exact when the row filter ran in the same statement (not applied afterwards in memory).
            bool rowFilterInSql = rlsPushdownAlreadyOccurred || string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql);
            if (rowFilterInSql && pageItems.TryGetValue(TableQueryItems.TotalCount, out var countObj) && countObj is long count)
            {
                totalCount = count;
            }
            else if (requireTotalCount)
            {
                throw new GatewayNotImplementedException("The total row count cannot be determined for this data source.");
            }
        }

        return new TableQueryPage(processedRows, decision, totalCount, unordered);
    }

    /// <summary>
    /// 4a.3: ordering columns must exist and be readable in clear text. Ordering by a masked or denied column would
    /// reveal the order of the protected values; unknown and forbidden columns get the same message (no oracle).
    /// </summary>
    private static IReadOnlyList<TableOrderBy> ValidateOrderBy(IReadOnlyList<TableOrderBy> orderBy, TableMetadata metadata, TableAccessDecision decision)
    {
        var validated = new List<TableOrderBy>(orderBy.Count);
        foreach (var item in orderBy)
        {
            var column = metadata.GetColumn(item.Column);
            if (column == null || decision.GetEffectiveColumnAccess(column.ColumnName, metadata) != ColumnAccessLevel.Clear)
            {
                throw new GatewayInvalidQueryException($"The column '{item.Column}' in '$orderby' does not exist or cannot be used for ordering.");
            }

            validated.Add(item with { Column = column.ColumnName });
        }

        return validated;
    }

    /// <summary>
    /// Befund 2.1 & SR15-30: Zero-Trust filter column validation. Columns referenced in $filter must exist and be readable
    /// in clear text. Filtering on masked or denied columns would turn pushdown queries into an inference oracle.
    /// Unknown and forbidden/masked columns return the exact same GatewayInvalidQueryException to prevent column existence oracles.
    /// </summary>
    private static void ValidateFilter(TableFilterClause filter, TableMetadata metadata, TableAccessDecision decision)
    {
        foreach (var colName in filter.ReferencedColumns)
        {
            var column = metadata.GetColumn(colName);
            if (column == null || decision.GetEffectiveColumnAccess(column.ColumnName, metadata) != ColumnAccessLevel.Clear)
            {
                throw new GatewayInvalidQueryException($"The column '{colName}' in '$filter' does not exist or cannot be used for filtering.");
            }
        }
    }

    private static bool TryReadTenantHeader(IReadOnlyDictionary<string, string[]>? requestHeaders, out TenantId tenant)
    {
        tenant = default;
        // One spelling: HTTP header names are case-insensitive; the dictionary of a non-HTTP caller is matched ordinally ignoring case.
        if (requestHeaders is null)
        {
            return false;
        }

        foreach (var (name, values) in requestHeaders)
        {
            if (string.Equals(name, "X-Tenant-ID", StringComparison.OrdinalIgnoreCase) && values.Length > 0 && TenantId.TryParse(values[0], out tenant))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// G5: Resolves catalog metadata and the effective access decision (consents, cache and row filters)
    /// for one table, without auditing and without reading data. A denied decision is returned, not thrown.
    /// Used by ExecuteTableQueryAsync and by the GraphQL tree queries, so both apply the same decision.
    /// </summary>
    public async Task<ResolvedTableAccess> ResolveTableAccessAsync(
        ClaimsPrincipal? principal,
        TableIdentifier table,
        IReadOnlyList<string>? requestedFields,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        CancellationToken ct = default)
    {
        if (principal == null || principal.Identity?.IsAuthenticated != true)
        {
            if (_options?.IsAnonymousAccessAllowed == true)
            {
                var anonSid = new Sid("S-1-5-21-DEV-ANONYMOUS");
                principal = new ClaimsPrincipal(new ClaimsIdentity(
                [
                    new Claim(ClaimTypes.PrimarySid, anonSid.Value),
                    new Claim(ClaimTypes.Name, "DEV_ANONYMOUS"),
                    new Claim(ClaimTypes.Role, "AnonymousUser")
                ], "InsecureAnonymousAuth"));
            }
            else
            {
                throw new GatewayUnauthorizedException("Authentication is required to query tables.");
            }
        }

        var userSidNullable = principal.GetUserSid();
        if (userSidNullable == null)
        {
            throw new GatewayUnauthorizedException("No valid user SID in the authentication token.");
        }
        var userSid = userSidNullable.Value;

        // Resolve TenantId upfront for cache and consent isolation (DT-A-12 / DT-SC-09).
        // The tenant is the stamped claim tenant (claims only; the HTTP ingress and the MCP session built it from a resolved tenant). The
        // development anonymous principal has no claim: it gets the configured default tenant only, and none without one (unresolved, 403).
        // A tenant header selects a tenant for a canonical ClusterAdmin only (same rule as SecurityContextFactory); a differing header from
        // any other principal, the dev-anonymous one included, is rejected without any state change.
        TenantId tenantId;
        var isDevAnonymous = string.Equals(principal.Identity?.AuthenticationType, "InsecureAnonymousAuth", StringComparison.Ordinal);
        if (isDevAnonymous)
        {
            tenantId = TenantResolver.EffectiveDefaultOf(_options?.Tenancy) is { } devDefault && devDefault.Value is not null
                ? devDefault
                : throw new TenantUnresolvedException();
        }
        else
        {
            var principalClaim = TenantClaimReader.Read(principal);
            if (principalClaim.Kind == ClaimTenantKind.Valid)
            {
                tenantId = principalClaim.Tenant;
            }
            else if (principalClaim.Kind == ClaimTenantKind.Invalid)
            {
                throw new TenantClaimInvalidException();
            }
            else if (Autheris.Domain.Security.ClusterAdminPolicy.IsCanonicalClusterAdmin(principal) && TryReadTenantHeader(requestHeaders, out var adminHeaderTenant))
            {
                tenantId = adminHeaderTenant; // ClusterAdmin without a tenant claim: the header names the tenant of the tenant-scoped operation
            }
            else
            {
                throw new TenantUnresolvedException();
            }
        }

        if (TryReadTenantHeader(requestHeaders, out var parsedFromHeader) &&
            !string.Equals(parsedFromHeader.Value, tenantId.Value, StringComparison.OrdinalIgnoreCase))
        {
            if (Autheris.Domain.Security.ClusterAdminPolicy.IsCanonicalClusterAdmin(principal))
            {
                tenantId = parsedFromHeader;
            }
            else
            {
                throw new GatewaySecurityException("Cross-tenant access forbidden.", "CROSS_TENANT_ACCESS_FORBIDDEN");
            }
        }

        // Verify table existence in metadata catalog (SG-12: inactive tables treated as not found)
        TableMetadata? metadata;
        try
        {
            metadata = await _metadataRepository.GetTableMetadataAsync(table, ct);
        }
        catch (TableMetadataUnavailableException)
        {
            throw new TableNotFoundException(table);
        }

        if (metadata == null || !metadata.Table.IsActive)
        {
            throw new TableNotFoundException(table);
        }

        var clientIp = _clientIpResolver?.ResolveClientIp();
        var secContext = Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(principal, tenantId, clientIp: clientIp);
        var accessRequest = new Autheris.Application.Policy.Pdp.AccessRequest(
            secContext,
            metadata,
            Autheris.Application.Policy.Pdp.AccessOperation.Read,
            Autheris.Application.Policy.Pdp.AccessTransport.Rest,
            Columns: requestedFields);
        var decision = await _accessDecisionPoint.DecideAsync(accessRequest, ct).ConfigureAwait(false);

        return new ResolvedTableAccess(metadata, decision, tenantId, userSid, principal);
    }

    /// <summary>
    /// O1/O2/O13: maps requested columns to their catalog spelling (deduplicated, request order). Throws for any column
    /// that is unknown or denied; the message is identical for both cases (no existence oracle). Denied columns are audited.
    /// </summary>
    private async Task<List<string>> ResolveRequestedFieldsAsync(
        IReadOnlyList<string> requestedFields,
        TableMetadata metadata,
        TableAccessDecision decision,
        IReadOnlyList<string> authorizedColumns,
        TenantId tenantId,
        Sid userSid,
        TableIdentifier table,
        string? traceId,
        CancellationToken ct)
    {
        var resolved = new List<string>(requestedFields.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var requested in requestedFields)
        {
            var trimmed = requested?.Trim();
            var catalogCol = metadata.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, trimmed, StringComparison.OrdinalIgnoreCase));
            if (catalogCol != null && decision.GetColumnAccess(catalogCol.ColumnName) == ColumnAccessLevel.Deny)
            {
                // O1: Gesperrte (Deny) Spalte: dieselbe Antwort wie unbekannt (kein Existenz-Orakel), Audit-Eintrag mit dem echten Grund.
                await GovernedQueryStages.RecordTableReadAsync(
                    _auditWriter, tenantId, userSid, table, allowed: false,
                    new Dictionary<string, object?>(StringComparer.Ordinal)
                    {
                        ["column"] = catalogCol.ColumnName,
                        ["reason"] = $"Column '{catalogCol.ColumnName}' access is denied by governance policy."
                    },
                    ct,
                    eventType: "COLUMN_ACCESS_DENIED",
                    traceId: traceId ?? string.Empty,
                    usageRecorder: _usageRecorder,
                    dataSource: metadata.Table.SourceName).ConfigureAwait(false);

                var echo = SqlIdentifierGuard.IsValidIdentifier(trimmed) ? trimmed : "(invalid name)";
                throw new GatewayInvalidQueryException($"The property '{echo}' does not exist or is not accessible.");
            }

            var catalogName = authorizedColumns.FirstOrDefault(c => string.Equals(c, trimmed, StringComparison.OrdinalIgnoreCase));
            if (catalogName == null)
            {
                var echo = SqlIdentifierGuard.IsValidIdentifier(trimmed) ? trimmed : "(invalid name)";
                throw new GatewayInvalidQueryException($"The property '{echo}' does not exist or is not accessible.");
            }
            if (seen.Add(catalogName))
            {
                resolved.Add(catalogName);
            }
        }
        return resolved;
    }

    private async ValueTask<IDisposable?> AcquireReadLeaseAsync(TenantId tenantId, Sid userSid, TableIdentifier table, int maxConcurrentReads, string? dataSource, CancellationToken ct)
    {
        if (_concurrencyGate == null || maxConcurrentReads <= 0)
        {
            return null;
        }

        var key = $"{tenantId.Value}|{userSid.Value}|{table.ToQualifiedName()}".ToLowerInvariant();
        var wait = TimeSpan.FromMilliseconds(_options?.DataSources?.TableReadWaitTimeoutMs ?? 0);
        var lease = await _concurrencyGate.EnterAsync(key, maxConcurrentReads, wait, ct).ConfigureAwait(false);
        if (lease == null)
        {
            _usageRecorder?.Record(
                new Autheris.Application.Usage.UsageFact(
                    table,
                    dataSource ?? string.Empty,
                    Autheris.Application.Usage.UsageOutcome.DenyRateLimit,
                    Rows: 0,
                    RowsMeasured: false,
                    AnalysisCost: 0,
                    Grants: [],
                    Source: default),
                tenantId,
                userSid);
            throw new GatewayThrottledException(ThrottledRetryAfterSeconds);
        }
        return lease;
    }

    private readonly Autheris.Application.VirtualFilters.IMandatoryRowFilterResolver? _mandatoryFilters;
    private readonly Autheris.Application.Governance.Contracts.ISchemaContractManager? _contractManager;
    private readonly IAccessProfileRepository? _accessProfileRepository;
    private readonly Microsoft.Extensions.Caching.Memory.IMemoryCache? _memoryCache;
    private readonly TypedPolicySources? _typedPolicies;

    /// <summary>
    /// Virtual filters: an in-memory row filter cannot evaluate their subqueries (it would return nothing and look like
    /// "no data"). Sources that filter in memory refuse the request instead (403 with reason).
    /// </summary>
    /// <summary>
    /// Virtual filters: an in-memory row filter cannot evaluate their subqueries (it would return nothing and look like
    /// "no data"). Sources that filter in memory refuse the request instead (403 with reason).
    /// </summary>
    public static void EnsureInMemoryFilterIsEnforceable(TableAccessDecision decision) =>
        InMemoryRowFilterEvaluator.EnsureInMemoryFilterIsEnforceable(decision);

    public static List<IReadOnlyDictionary<string, object?>> FilterRows(
        List<IReadOnlyDictionary<string, object?>> rows,
        string rowFilterSql,
        TableMetadata metadata,
        IReadOnlyDictionary<string, object?>? parameters = null) =>
        InMemoryRowFilterEvaluator.FilterRows(rows, rowFilterSql, metadata, parameters);

    /// <summary>filters by the decision's typed row policy (text only for a decision without one).</summary>
    public static List<IReadOnlyDictionary<string, object?>> FilterRows(
        List<IReadOnlyDictionary<string, object?>> rows,
        TableAccessDecision decision,
        TableMetadata metadata) =>
        InMemoryRowFilterEvaluator.FilterRows(rows, decision, metadata);

    internal static bool IsTypeStrictRowFilter(string normalizedSql, System.Data.DataTable table) =>
        InMemoryRowFilterEvaluator.IsTypeStrictRowFilter(normalizedSql, table);

    public async Task<TableAccessDecision> CheckTableAccessAsync(
        ClaimsPrincipal? principal,
        TableIdentifier table,
        CancellationToken ct = default)
    {
        TableMetadata? metadata;
        try
        {
            metadata = await _metadataRepository.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
        }
        catch (TableMetadataUnavailableException)
        {
            metadata = null;
        }

        if (metadata == null || !metadata.Table.IsActive)
        {
            return TableAccessDecision.Denied(table, $"Table '{table}' not found in metadata catalog.");
        }

        return await CheckTableAccessAsync(principal, metadata, recordAudit: true, ct).ConfigureAwait(false);
    }

    public async Task<TableAccessDecision> CheckTableAccessAsync(
        ClaimsPrincipal? principal,
        TableMetadata metadata,
        bool recordAudit = true,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        var table = metadata.Identifier;

        using var _ = _drainController?.TrackQuery();
        if (principal == null || principal.Identity?.IsAuthenticated != true)
        {
            return TableAccessDecision.Denied(table, "Authentication required.");
        }

        var userSidNullable = principal.GetUserSid();
        if (userSidNullable == null)
        {
            return TableAccessDecision.Denied(table, "Valid user SID required.");
        }
        var userSid = userSidNullable.Value;

        if (!metadata.Table.IsActive)
        {
            return TableAccessDecision.Denied(table, $"Table '{table}' not found in metadata catalog.");
        }

        var tenantId = principal.GetTenantId();
        var clientIp = _clientIpResolver?.ResolveClientIp();
        var secContext = Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(principal, tenantId, clientIp: clientIp);
        var accessRequest = new Autheris.Application.Policy.Pdp.AccessRequest(
            secContext,
            metadata,
            Autheris.Application.Policy.Pdp.AccessOperation.Read,
            Autheris.Application.Policy.Pdp.AccessTransport.Rest);
        var decision = await _accessDecisionPoint.DecideAsync(accessRequest, ct).ConfigureAwait(false);

        if (recordAudit)
        {
            // F-OPS-02: W3C Trace Correlation (the stage defaults the trace id to the current trace)
            await GovernedQueryStages.RecordTableReadAsync(
                _auditWriter, tenantId, userSid, table, decision.IsAllowed,
                GovernedQueryStages.DecisionDetails(decision, includeVirtualFilters: false), ct,
                eventType: "CHILD_RELATION_CHECK",
                usageRecorder: _usageRecorder,
                dataSource: metadata.Table.SourceName,
                grants: decision.Grants).ConfigureAwait(false);
        }

        return decision;
    }

    internal static bool IsHmacRule(MaskingRule rule) => rule.IsHmac;

    /// <summary>
    /// SEC D-3: returns a tenant-scoped copy of HMAC rules and the rule itself for every other rule type.
    /// Idempotent: a rule that is already tenant-scoped is never scoped twice.
    /// </summary>
    internal static MaskingRule ScopeRuleForTenant(MaskingRule rule, string? tenant, string? defaultKeyId) =>
        !string.IsNullOrWhiteSpace(tenant) && IsHmacRule(rule) ? CreateTenantScopedHmacRule(rule, tenant, defaultKeyId) : rule;

    internal static MaskingRule CreateTenantScopedHmacRule(MaskingRule rule, string tenant, string? defaultKeyId) =>
        MaskingRule.CreateTenantScopedHmacRule(rule, tenant, defaultKeyId);

    public async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteDeclarativeHttpReadAsync(
        TableMetadata table,
        ClaimsPrincipal principal,
        TableAccessDecision decision,
        IReadOnlyDictionary<string, object?>? queryArguments = null,
        IReadOnlyList<string>? requestedFields = null,
        IReadOnlyDictionary<string, string[]>? requestHeaders = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(decision);

        if (table.DataSourceType != DataSourceType.HttpDeclarative)
        {
            throw new GatewayNotImplementedException($"Table '{table.Identifier}' has data source type '{table.DataSourceType}', not HttpDeclarative.");
        }

        if (!decision.IsAllowed)
        {
            throw new UnauthorizedAccessException($"Access denied for '{table.Identifier}'.");
        }

        await _transportGate.EnsureCatalogSourceAsync(
            Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(table), ct).ConfigureAwait(false);
        InMemoryRowFilterEvaluator.EnsureInMemoryFilterIsEnforceable(decision);

        var executor = _dataSourceExecutors?.FirstOrDefault(static e => e.SupportedType == DataSourceType.HttpDeclarative)
            ?? throw new GatewayNotImplementedException($"No executor is registered for DataSourceType '{DataSourceType.HttpDeclarative}'.");

        var sourceName = string.IsNullOrWhiteSpace(table.Table.SourceName)
            ? table.Identifier.Domain
            : table.Table.SourceName;

        var ctx = new DataSourceExecutionContext(
            sourceName,
            table,
            principal,
            decision,
            queryArguments ?? new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase),
            requestedFields ?? Array.Empty<string>(),
            requestHeaders);
        return await executor.ExecuteAsync(ctx, ct).ConfigureAwait(false);
    }
}
