namespace Autheris.Application.Sql.Services;

using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Paging;
using Autheris.Application.Sql.Pipeline;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;

/// <summary>
/// AR-05 / Security invariant 1: Modularized SQL Rewriter executing the 5 strictly ordered pipeline stages.
/// Stage 1: AnalyseAndStatementPolicy (AST parse, statement type, function security)
/// Stage 2: IdentityResolution (User, Tenant, Roles, DataSource validation)
/// Stage 3: GovernanceResolution (TableAccessPolicy, RLS filters, column masking)
/// Stage 4: RewriteOptions (typed GovernancePolicy via GovernancePolicyFactory, CompileRequest, dialect, function allowlists)
/// Stage 5: SecureRewrite (ISqlEngine.Compile: every value bound, value-free template cache inside the engine)
/// </summary>
public sealed partial class GovernedSqlRewriter : ISqlRewritePipeline
{
    // 07(e): "__rls_ks" is the reserved prefix of the key-set subquery parameters. A pure deny check; the text never decides whether later steps run.
    private static TrinoSqlEngine.Ast.Security.FunctionNotPermittedException FunctionNotPermitted(SqlQueryMetadata metadata, string functionName)
    {
        int? line = null;
        int? column = null;
        if (metadata.FunctionCallSites is { } sites)
        {
            foreach (var site in sites)
            {
                if (string.Equals(site.Name, functionName, StringComparison.Ordinal))
                {
                    line = site.Line;
                    column = site.Column;
                    break;
                }
            }
        }

        return new TrinoSqlEngine.Ast.Security.FunctionNotPermittedException(functionName, line, column);
    }

    private static void ThrowIfReservedGatewayIdentifier(string rawSql)
    {
        if (rawSql.Contains(InternalParameterPrefix, StringComparison.OrdinalIgnoreCase) || rawSql.Contains("__rls_ks", StringComparison.OrdinalIgnoreCase))
        {
            throw new WebSqlPolicyException("The SQL statement references a reserved gateway identifier.");
        }
    }

    private static readonly SqlTokenSecurityOptions AnalysisTokenOptions = ClientSqlTokenPolicy.Analysis;

    private const string InternalParameterPrefix = GovernedSqlExecutionService.InternalParameterPrefix;

    private readonly ISqlEngine _sqlEngine;
    private readonly GovernancePolicyFactory? _policyFactory;
    private readonly ISqlSecurityValidator _sqlSecurityValidator;
    private readonly IOptions<GatewayOptions> _options;
    private readonly IConsentResolutionService? _consentResolution;
    private readonly ITableMetadataRepository? _tableRepository;
    private readonly IClientIpResolver? _clientIpResolver;
    private readonly ILogger? _logger;
    private readonly IConsentCacheService? _consentCache;
    private readonly IConsentRepository? _consentRepository;
    private readonly IMandatoryRowFilterResolver? _mandatoryFilters;
    private readonly ISchemaContractManager? _contractManager;
    private readonly IAccessProfileRepository? _accessProfileRepository;
    private readonly IMemoryCache? _memoryCache;
    private readonly SqlDataSourceResolver _dataSourceResolver;
    private readonly AnalyticsOptions _analyticsOptions;
    private readonly IProtectionSnapshotProvider? _protectionProvider;
    private readonly TypedPolicySources? _typedPolicies;
    private readonly Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? _timeZoneState;   // null = conversion unavailable (fail closed)
    private readonly Autheris.Application.Policy.Pdp.IAccessDecisionPoint _accessDecisionPoint;
    private readonly SqlStage1AnalysisCache _stage1Analyses;

    public IReadOnlyList<SqlRewriteStageOrder> StageOrder =>
    [
        SqlRewriteStageOrder.AnalyseAndStatementPolicy,
        SqlRewriteStageOrder.IdentityResolution,
        SqlRewriteStageOrder.GovernanceResolution,
        SqlRewriteStageOrder.RewriteOptions,
        SqlRewriteStageOrder.SecureRewrite
    ];

    public GovernedSqlRewriter(
        IOptions<GatewayOptions> options,
        IConsentResolutionService? consentResolution = null,
        ITableMetadataRepository? tableRepository = null,
        IClientIpResolver? clientIpResolver = null,
        ILogger? logger = null,
        IConsentRepository? consentRepository = null,
        ISqlEngine? sqlEngine = null,
        GovernancePolicyFactory? policyFactory = null,
        ISqlSecurityValidator? sqlSecurityValidator = null,
        IConsentCacheService? consentCache = null,
        IMandatoryRowFilterResolver? mandatoryFilters = null,
        ISchemaContractManager? contractManager = null,
        IAccessProfileRepository? accessProfileRepository = null,
        IMemoryCache? memoryCache = null,
        SqlDataSourceResolver? dataSourceResolver = null,
        TypedPolicySources? typedPolicies = null,
        Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? timeZoneState = null,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint? accessDecisionPoint = null,
        IOptions<AnalyticsOptions>? analyticsOptions = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        Microsoft.Extensions.DependencyInjection.IServiceProviderIsService? servicePresence = null,
        IHitLStepUpEnforcer? hitlStepUpEnforcer = null,
        SqlStage1AnalysisCache? analysisCache = null,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? liveEnablement = null)
    {
        _hitlStepUpEnforcer = hitlStepUpEnforcer;
        // The host injects the process-wide singleton; a rewriter built without it (tests) keeps a small cache of its own.
        _stage1Analyses = analysisCache ?? new SqlStage1AnalysisCache(capacity: 64);
        _analyticsOptions = analyticsOptions?.Value ?? new AnalyticsOptions();
        _protectionProvider = protectionProvider;
        _accessDecisionPoint = accessDecisionPoint ?? Autheris.Application.Policy.Pdp.AccessDecisionPointFallback.CreateOrThrow(
            servicePresence,
            nameof(GovernedSqlRewriter),
            () => new Autheris.Application.Policy.Pdp.AccessDecisionPoint(
                options,
                consentResolution,
                consentRepository,
                consentCache,
                clientIpResolver,
                mandatoryFilters,
                contractManager,
                accessProfileRepository,
                memoryCache,
                accessProfileCache: null,
                typedPolicies,
                protectionProvider: protectionProvider));
        _timeZoneState = timeZoneState;
        _typedPolicies = typedPolicies;
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _consentResolution = consentResolution;
        _tableRepository = tableRepository; _clientIpResolver = clientIpResolver;
        _logger = logger; _consentRepository = consentRepository;
        _sqlEngine = sqlEngine ?? FastSqlEngine.Default; _policyFactory = policyFactory;
        _sqlSecurityValidator = sqlSecurityValidator ?? new DefaultSqlSecurityValidator();
        _consentCache = consentCache;
        _mandatoryFilters = mandatoryFilters; _contractManager = contractManager;
        _accessProfileRepository = accessProfileRepository; _memoryCache = memoryCache;
        _dataSourceResolver = dataSourceResolver ?? new SqlDataSourceResolver(_options, logger, liveEnablement);
    }

    internal Autheris.Application.Policy.Pdp.IAccessDecisionPoint AccessDecisionPoint => _accessDecisionPoint;

    /// <summary>
    /// G-6: runs the whole governed pipeline up to and including <see cref="ISqlEngine.Compile"/> and discards the result. The caller
    /// learns whether the statement would be accepted; no SQL text leaves the pipeline (Arrow Flight <c>GetFlightInfo</c>).
    /// </summary>
    public async Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        await RewriteCoreAsync(rawSql, user, tenantId, dataSourceName: null, dmlContext: null, ct, enforceStepUp: false).ConfigureAwait(false);
    }

    public async Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        string? dataSourceName,
        string transport,
        CancellationToken ct = default)
    {
        await RewriteCoreAsync(rawSql, user, tenantId, dataSourceName, dmlContext: null, ct, transport: transport, enforceStepUp: false).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>> ValidateWithHintsAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        string? dataSourceName,
        string transport,
        bool readOnlyRequired = false,
        CancellationToken ct = default)
    {
        var rewrite = await RewriteCoreAsync(
            rawSql,
            user,
            tenantId,
            dataSourceName,
            dmlContext: null,
            ct,
            readOnlyRequired: readOnlyRequired,
            transport: transport,
            enforceStepUp: false).ConfigureAwait(false);
        return rewrite.IndexHints ?? Array.Empty<Autheris.Domain.Model.WebSqlIndexHint>();
    }

    /// <summary>The compiled statement of the governed pipeline (internal; the tests assert on the compiled text and its binds).</summary>
    internal async Task<CompiledSql> CompileAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
        (await RewriteCoreAsync(rawSql, user, tenantId, dataSourceName: null, dmlContext: null, ct, transport: SqlTransports.WebSql).ConfigureAwait(false)).Compiled;

    /// <summary>
    /// The analysis behind Stage 1: the length and reserved-identifier guards, then the analysis of the statement with
    /// <see cref="ClientSqlTokenPolicy.Analysis"/> from the process-wide analysis cache. Engine errors propagate unchanged.
    /// </summary>
    private async Task<SqlQueryMetadata> AnalyzeClientStatementAsync(string rawSql, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(rawSql))
        {
            throw new ArgumentException("SQL query cannot be empty or whitespace.", nameof(rawSql));
        }

        var webSqlOptions = _options.Value.WebSql;
        if (rawSql.Length > webSqlOptions.MaxQueryLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(rawSql),
                $"SQL query length ({rawSql.Length}) exceeds the maximum allowed limit of {webSqlOptions.MaxQueryLength} characters.");
        }

        ThrowIfReservedGatewayIdentifier(rawSql);

        // the analysis is a pure function of the text, the token options and the engine, so a successful result is shared between
        // requests (see SqlStage1AnalysisCache for the key). Only the policy checks of the caller run every time.
        return await _stage1Analyses.AnalyzeAsync(_sqlEngine, rawSql, AnalysisTokenOptions, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Stage 1 analysis with its exception mapping. A caller that needs the statement type before the rewrite (paging) therefore accepts and
    /// rejects exactly the statements Stage 1 does, with the same errors, and the rewrite that follows reuses the cached analysis instead of
    /// parsing again. A parser rejection never leaves as a bare cancellation.
    /// </summary>
    internal async Task<SqlQueryMetadata> AnalyzeStage1Async(string rawSql, CancellationToken ct)
    {
        try
        {
            return await AnalyzeClientStatementAsync(rawSql, ct).ConfigureAwait(false);
        }
        catch (WebSqlPolicyException)
        {
            throw;
        }
        catch (SecurityException secEx)
        {
            _logger?.Warning(secEx, "WebSQL statement rejected by SQL analyzer.");
            throw new WebSqlPolicyException("The SQL statement uses a construct that is not permitted by the WebSQL security policy.", secEx);
        }
        catch (OperationCanceledException timeoutEx) when (!ct.IsCancellationRequested && timeoutEx.InnerException is TimeoutException)
        {
            throw new WebSqlPolicyException("The SQL statement exceeded the parser time budget.", timeoutEx);
        }
        catch (OperationCanceledException parseEx) when (!ct.IsCancellationRequested)
        {
            throw new ArgumentException("The SQL statement could not be parsed.", nameof(rawSql), parseEx);
        }
    }

    internal async Task<GovernedRewrite> RewriteCoreAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        string? dataSourceName,
        DmlAuditContext? dmlContext,
        CancellationToken ct,
        SqlRowLimit? rowLimit = null,
        bool probeExtraRow = false,
        bool plannedTableRead = false, IReadOnlySet<string>? gatewayLikePatternParameters = null,
        ClientListShapes? clientLists = null,
        ClientNullShapes? clientNulls = null,
        SqlPageWindow? page = null,
        bool readOnlyRequired = false,
        string? transport = null,
        TrinoSqlEngine.KeysetSeek? keysetSeek = null,
        bool hasNextToken = false,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision>? plannedTableDecisions = null,
        int? plannedMinGroupSize = null,
        bool plannedMetricViewRowReadEquivalent = false,
        bool enforceStepUp = true)
    {
        if (string.IsNullOrWhiteSpace(rawSql))
        {
            throw new ArgumentException("SQL query cannot be empty or whitespace.", nameof(rawSql));
        }

        ArgumentNullException.ThrowIfNull(user);

        var webSqlOptions = _options.Value.WebSql;
        // WebSql:Enabled switches the client SQL endpoints; a gateway-planned table read is governed below like any other statement.
        if (!webSqlOptions.Enabled && !plannedTableRead)
        {
            throw new WebSqlPolicyException("WebSQL execution is disabled by gateway configuration.", GovernedSqlErrorCodes.EndpointDisabled);
        }

        // Stage 1: Analyse & Statement-Policy (SEC C-01, SEC C-01/H-14)
        SqlQueryMetadata metadata = await AnalyzeStage1Async(rawSql, ct).ConfigureAwait(false);
        if (dmlContext != null)
        {
            dmlContext.Analysis = metadata;
        }

        // answered from the analysis alone, before any table lookup, so the response never depends on whether a
        // name is an existing, a forbidden or an unknown table. A recursive WITH in DML is never permitted (read-only scope).
        if (readOnlyRequired && metadata.StatementType != SqlStatementType.Select)
        {
            throw new WebSqlPolicyException("This SQL endpoint cannot be executed via HTTP GET.", GovernedSqlErrorCodes.MethodNotAllowed);
        }

        if (dmlContext != null)
        {
            dmlContext.HasRecursiveCte = metadata.HasRecursiveCte;
        }

        if (metadata.HasNonRecursiveSelfReference ||
            (metadata.HasRecursiveCte && (!webSqlOptions.AllowRecursiveCte || metadata.StatementType != SqlStatementType.Select)))
        {
            if (dmlContext != null && metadata.StatementType is SqlStatementType.Insert or SqlStatementType.Update or SqlStatementType.Delete)
            {
                dmlContext.StatementType = metadata.StatementType;   // so the rejection is audited as a DML rejection
                dmlContext.Tables = metadata.ReferencedTables.Select(t => t.FullName).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            }

            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "recursive common table expression");
        }

        if (metadata.StatementType == SqlStatementType.Ddl)
        {
            throw new WebSqlPolicyException(
                "DDL statements (CREATE, DROP, ALTER, TRUNCATE, GRANT, REVOKE) are strictly forbidden in WebSQL.",
                GovernedSqlErrorCodes.StatementNotPermitted);
        }

        bool isDml = ValidateDmlStatementAndTransport(metadata, dmlContext, transport);

        if (metadata.StatementType != SqlStatementType.Select && (!isDml || !_options.Value.IsWebSqlDmlAllowed))
        {
            throw new WebSqlPolicyException(
                $"WebSQL only permits read-only SELECT statements by default. Received '{metadata.StatementType}' operation. DML must be explicitly enabled via configuration.",
                GovernedSqlErrorCodes.StatementNotPermitted)
            {
                AuditDenyCode = isDml ? DmlDenyCodes.DmlDisabled : null
            };
        }

        if (isDml)
        {
            // The read-only marking wins over the scope; without the explicit scope every token is read-only.
            if (user.IsReadOnly() || !user.HasWriteScope())
            {
                throw new WebSqlPolicyException(
                    "This token only permits read access; DML statements are rejected.",
                    WebSqlPolicyException.ReadOnlyTokenCode);
            }
        }

        if (metadata.ReferencedTables.Count == 0)
        {
            throw new WebSqlPolicyException("WebSQL statements must reference at least one governed catalog table. Table-less statements (e.g. standalone function calls) are not permitted.");
        }

        if (metadata.TableFunctionCalls is { Count: > 0 } || metadata.HasSessionProperties || metadata.HasInlineFunctionDefinitions)
        {
            throw new WebSqlPolicyException("Table functions, session properties and inline function definitions are not permitted in WebSQL.");
        }

        if (metadata.FunctionCalls is { Count: > 0 })
        {
            // G-9: the denylist only (no allowlist yet; the dialect allowlist is applied in stage 4).
            foreach (var functionName in metadata.FunctionCalls)
            {
                if (SqlFunctionPolicy.IsDeniedByDefault(functionName))
                {
                    throw FunctionNotPermitted(metadata, functionName);
                }
            }
        }

        // -------------------------------------------------------------
        // Stage 2: Identity Resolution & Data Source Binding
        // -------------------------------------------------------------
        bool consentBypassed = _options.Value.IsConsentBypassed;
        var userSidNullable = user.GetUserSid();
        if (userSidNullable == null && !consentBypassed)
        {
            throw new WebSqlPolicyException("An authenticated user identity is required for WebSQL.");
        }

        var userSid = userSidNullable ?? new Sid("anonymous");
        var groupSids = user.GetGroupSids();
        var roles = user.GetUserRoles();
        var clientIp = ResolveClientIp();

        var actionAttribute = new Dictionary<string, object?>
        {
            ["gql.action"] = isDml ? "write" : "read",
            ["action"] = isDml ? "write" : "read"
        };

        async Task<TableAccessDecision> DecideTableAsync(TableMetadata tableMeta, TableIdentifier resolvedId, List<string> colList)
        {
            var secContext = Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(user, tenantId, clientIp: clientIp);
            var req = new Autheris.Application.Policy.Pdp.AccessRequest(
                secContext,
                tableMeta,
                Autheris.Application.Policy.Pdp.AccessOperation.Read,
                Autheris.Application.Policy.Pdp.AccessTransport.WebSql,
                Columns: colList);
            return await _accessDecisionPoint.DecideAsync(req, ct).ConfigureAwait(false);
        }

        DmlDependencyScan? dependencyScan = null;

        var distinctCatalogs = metadata.ReferencedTables
            .Where(t => !string.IsNullOrWhiteSpace(t.Catalog))
            .Select(t => t.Catalog!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (distinctCatalogs.Count > 1)
        {
            if (_options.Value.WebSql?.CrossSource?.Enabled == true)
            {
                throw new CrossSourceRoutingException();
            }

            throw new WebSqlPolicyException("Cross-catalog queries across multiple data sources are not supported in WebSQL.");
        }

        if (!string.IsNullOrWhiteSpace(dataSourceName) &&
            distinctCatalogs.Count == 1 &&
            !string.Equals(distinctCatalogs[0], dataSourceName, StringComparison.OrdinalIgnoreCase))
        {
            _logger?.LogWarning("WebSQL rejected statement: query catalog '{Catalog}' does not match data source '{DataSource}'.", distinctCatalogs[0], dataSourceName);
            throw new WebSqlPolicyException($"Query catalog '{distinctCatalogs[0]}' does not match requested data source '{dataSourceName}'.") { AuditDenyCode = DmlDenyCodes.CatalogMismatch };
        }

        if ((distinctCatalogs.Count == 1 && Autheris.Application.Products.ProductSource.IsProductSource(distinctCatalogs[0])) ||
            (distinctCatalogs.Count == 0 && Autheris.Application.Products.ProductSource.IsProductSource(dataSourceName)))
        {
            throw new CrossSourceRoutingException();
        }

        string effectiveDataSourceName;
        if (!string.IsNullOrWhiteSpace(dataSourceName))
        {
            effectiveDataSourceName = dataSourceName;
        }
        else if (distinctCatalogs.Count == 1)
        {
            // #320: a catalog the caller may not use answers like an unknown table (SQL_POLICY_DENIED), before any metadata lookup.
            if (!_dataSourceResolver.TryResolveAllowedDataSource(distinctCatalogs[0], tenantId, out effectiveDataSourceName!))
            {
                var catalogTarget = metadata.ReferencedTables.First(t => string.Equals(t.Catalog, distinctCatalogs[0], StringComparison.OrdinalIgnoreCase));
                throw SqlDataSourceResolver.TableDenied(catalogTarget, DmlDenyCodes.DataSourceNotAllowed);
            }
        }
        else
        {
            effectiveDataSourceName = _dataSourceResolver.ResolveAllowedDataSource(null, tenantId);
        }

        // #668: a catalog entry does not record its connection (its source is the logical name), so the connection follows from the logical
        // name and WebSql:DataSourceMappings. The logical name stays the catalog domain and the allowlist name; dialect, credentials and the
        // transport profile come from the connection key. A mapping that does not resolve to one connection denies.
        string connectionKey = _dataSourceResolver.ResolveConnectionKey(effectiveDataSourceName)
            ?? (SqlDataSourceResolver.TryGetMapping(_options.Value.WebSql, effectiveDataSourceName, out _) ? string.Empty : effectiveDataSourceName);
        if (connectionKey.Length == 0)
        {
            _logger?.LogWarning("WebSQL rejected data source {DataSource}: its mapping does not resolve to a configured connection.", effectiveDataSourceName);
            throw new WebSqlPolicyException(Autheris.Application.Sql.Services.SqlDataSourceResolver.DataSourceNotEnabledMessage) { AuditDenyCode = DmlDenyCodes.DataSourceNotMapped };
        }

        // -------------------------------------------------------------
        // Stage 3: Table, Consent, RLS & Masking Resolution
        // -------------------------------------------------------------
        // X1: stage 3 only decides. The typed decisions (typed row policy, typed masks) go to GovernancePolicyFactory in stage 4; the
        // tenant predicate is built by the compiler from the catalog's tenant column.
        var decisions = new Dictionary<TableIdentity, TableAccessDecision>();
        var decidedTableMetadata = new Dictionary<TableIdentity, TableMetadata>();
        var decidedTargets = new Dictionary<TableIdentity, TableAccessTarget>();
        var tablesWithoutRls = new HashSet<TableIdentity>();
        var accessedTables = new List<TableIdentifier>();
        var datasetFacts = new List<Autheris.Application.Sql.Tree.DatasetAccessFacts>();
        var virtualFilters = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        var callerAttributes = new Dictionary<string, IReadOnlyList<CallerAttributeAuditEntry>>(StringComparer.OrdinalIgnoreCase);
        var accessedTableSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        DatabaseDialect? targetDatabaseDialect = _dataSourceResolver.ResolveConnectionDialect(effectiveDataSourceName);

        var referenceSpellings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int tableIndex = 0; tableIndex < metadata.ReferencedTables.Count; tableIndex++)
        {
            var target = metadata.ReferencedTables[tableIndex];
            if (referenceSpellings.TryGetValue(target.FullName, out var firstSpelling) &&
                !string.Equals(firstSpelling, target.FullName, StringComparison.Ordinal))
            {
                _logger?.LogWarning("WebSQL rejected table {Table}: referenced with differing letter case ('{First}').", target.FullName, firstSpelling);
                throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.TableNameConflict);
            }

            referenceSpellings[target.FullName] = target.FullName;
        }

        DmlWritePermit? writePermit = null;
        long? dmlMaxRowsCap = null;
        var stepUpTargets = new List<HitLStepUpTableTarget>();
        for (int tableIndex = 0; tableIndex < metadata.ReferencedTables.Count; tableIndex++)
        {
            var target = metadata.ReferencedTables[tableIndex];
            bool isDmlTarget = isDml && tableIndex == 0;
            TableIdentifier tableId = SqlDataSourceResolver.ResolveTableIdentifier(target, effectiveDataSourceName);
            TableIdentifier resolvedId = tableId;
            TableMetadata? tableMeta = null;
            if (_tableRepository != null)
            {
                tableMeta = await _tableRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);

                string? backendDefaultSchema = targetDatabaseDialect switch
                {
                    DatabaseDialect.SqlServer => "dbo",
                    _ => null
                };
                if (string.IsNullOrWhiteSpace(target.Schema) && backendDefaultSchema != null &&
                    !TableIdentifier.TryParse(target.FullName, out _))
                {
                    var backendId = new TableIdentifier(tableId.Domain, backendDefaultSchema, tableId.TableName);
                    var backendMeta = await _tableRepository.GetTableMetadataAsync(backendId, ct).ConfigureAwait(false);
                    if (backendMeta != null && tableMeta != null)
                    {
                        _logger?.LogWarning("WebSQL rejected table {Table}: catalogued under both '{PublicId}' and '{BackendId}'.", target.FullName, tableId, backendId);
                        throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.TableNameConflict);
                    }

                    if (backendMeta != null)
                    {
                        tableMeta = backendMeta;
                        tableId = backendId;
                        resolvedId = backendId;
                    }
                }

                if (tableMeta == null && !string.Equals(tableId.Domain, "default", StringComparison.OrdinalIgnoreCase))
                {
                    resolvedId = new TableIdentifier("default", tableId.Schema, tableId.TableName);
                    tableMeta = await _tableRepository.GetTableMetadataAsync(resolvedId, ct).ConfigureAwait(false);
                }
            }

            // The log names the reason (#669); the caller receives the same denial for every unusable table.
            if (tableMeta == null)
            {
                _logger?.LogWarning("WebSQL rejected table {Table}: no catalog metadata is registered.", target.FullName);
                throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.TableNotRegistered);
            }

            if (!tableMeta.Table.IsActive)
            {
                _logger?.LogWarning("WebSQL rejected table {Table}: the catalog entry is inactive.", target.FullName);
                throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.TableInactive);
            }

            if (tableMeta.Columns.Count == 0)
            {
                _logger?.LogWarning("WebSQL rejected table {Table}: the catalog entry declares no columns.", target.FullName);
                throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.TableNoColumns);
            }

            if (string.Equals(resolvedId.Domain, "default", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(tableId.Domain, "default", StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(tableMeta.Table.SourceName) ||
                    !string.Equals(tableMeta.Table.SourceName, effectiveDataSourceName, StringComparison.OrdinalIgnoreCase))
                {
                    _logger?.LogWarning("WebSQL rejected table {Table}: uncatalogued under data source '{DataSource}' and fallback 'default' does not match source.",
                        target.FullName, effectiveDataSourceName);
                    throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.TableSourceMismatch);
                }
            }

            if (!string.IsNullOrWhiteSpace(tableMeta.Table.SourceName) &&
                !string.Equals(tableMeta.Table.SourceName, effectiveDataSourceName, StringComparison.OrdinalIgnoreCase))
            {
                if (_options.Value.WebSql?.CrossSource?.Enabled == true)
                {
                    throw new CrossSourceRoutingException();
                }

                _logger?.LogWarning("WebSQL rejected table {Table}: catalog source does not match the requested data source.", target.FullName);
                throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.TableSourceMismatch);
            }

            if (!string.IsNullOrWhiteSpace(target.Catalog))
            {
                if (!string.Equals(target.Catalog, effectiveDataSourceName, StringComparison.OrdinalIgnoreCase))
                {
                    if (_options.Value.WebSql?.CrossSource?.Enabled == true)
                    {
                        throw new CrossSourceRoutingException();
                    }

                    _logger?.LogWarning("WebSQL rejected table {Table}: catalog '{Catalog}' does not match active data source '{DataSource}'.",
                        target.FullName, target.Catalog, effectiveDataSourceName);
                    throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.CatalogMismatch);
                }
            }

            var colList = tableMeta.Columns.Select(c => c.ColumnName).ToList();
            bool hasTableDialect = DatabaseDialectExtensions.TryParseDialect(tableMeta.Table.SourceType, out var tableDialect);
            bool executableSqlTable = tableMeta.Table.DataSourceType == DataSourceType.Sql &&
                                      hasTableDialect &&
                                      SqlDialectMapper.IsExecutable(tableDialect);

            TableAccessDecision decision = null!;
            if (!isDmlTarget)
            {
                if (!isDml && metadata.StatementType == SqlStatementType.Select &&
                    plannedTableRead && plannedTableDecisions is not null &&
                    plannedTableDecisions.TryGetValue(tableMeta.Identifier, out var preEvaluated) &&
                    preEvaluated is { EvaluatedByPdp: true, EvaluatedAsProductDefiner: false } &&
                    preEvaluated.Table == tableMeta.Identifier)
                {
                    decision = preEvaluated;
                }
                else if (!isDml && metadata.StatementType == SqlStatementType.Select && plannedTableRead &&
                         Autheris.Application.Products.ProductDefinerReadScope.TryGetDecision(user, tenantId, tableMeta, out var definerDecision))
                {
                    decision = definerDecision;
                }
                else
                {
                    decision = await DecideTableAsync(tableMeta, resolvedId, colList).ConfigureAwait(false);
                }

                if (!decision.IsAllowed)
                {
                    _logger?.LogWarning("WebSQL access to table {Table} denied: {Reasons}", target.FullName, string.Join("; ", decision.DeniedReasons));
                    throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.ReadDenied, FirstReasonCode(decision));
                }
            }

            // Check order of the DML block: tenant column (every referenced executable SQL table), dependency set, write decision.
            bool dmlWithoutTenantColumn = isDml && executableSqlTable && tableMeta.TenantColumnName is null;
            if (dmlWithoutTenantColumn && !IsDmlTenantExempt(resolvedId, _options.Value.DataSources?.TenantColumnExemptTables))
            {
                _logger?.LogWarning("WebSQL DML on table {Table} without a tenant column is refused.", target.FullName);
                throw new WebSqlPolicyException("WebSQL DML on a table without a tenant column is not permitted.", GovernedSqlErrorCodes.PolicyViolation)
                {
                    AuditDenyCode = DmlDenyCodes.TenantColumnMissing
                };
            }

            string? tenantColumn = !executableSqlTable || dmlWithoutTenantColumn
                ? null
                : TableMetadata.RequireTenantColumnOrThrow(
                    tableMeta,
                    _options.Value.DataSources?.RequireTenantColumn == true,
                    _options.Value.DataSources?.TenantColumnExemptTables);
            if (tenantColumn != null)
            {
                if (!SqlIdentifierGuard.IsValidIdentifier(tenantColumn))
                {
                    throw new InvalidOperationException($"The tenant column '{tenantColumn}' of {target.FullName} is not a plain identifier; the query is refused (fail-closed).");
                }
            }

            if (isDmlTarget)
            {
                if (executableSqlTable)
                {
                    dependencyScan ??= new DmlDependencyScan(_tableRepository!, DecideTableAsync, effectiveDataSourceName);
                    bool isReadByPolicy;
                    try
                    {
                        isReadByPolicy = await dependencyScan.IsReadAsync(resolvedId, ct).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not WebSqlPolicyException && !ct.IsCancellationRequested)
                    {
                        _logger?.LogError("WebSQL DML dependency scan failed for table {Table} ({FailureType}); failing closed.", target.FullName, ex.GetType().Name);
                        throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.DependencyScanFailed);
                    }

                    if (isReadByPolicy)
                    {
                        _logger?.LogWarning("WebSQL DML target {Table} is read by a row policy and is refused.", target.FullName);
                        throw new WebSqlPolicyException("WebSQL DML on a table that a row policy reads is not permitted.", GovernedSqlErrorCodes.PolicyViolation)
                        {
                            AuditDenyCode = DmlDenyCodes.TargetReadByRowPolicy
                        };
                    }
                }

                (decision, writePermit, dmlMaxRowsCap) = await AuthorizeDmlTargetAsync(user, tenantId, tableMeta, target, metadata, clientIp, transport, ct).ConfigureAwait(false);
            }

            // Source type and executable-dialect checks run only after access is permitted so unauthorized callers never learn table existence or type.
            if (tableMeta.Table.DataSourceType != DataSourceType.Sql)
            {
                if (_options.Value.WebSql?.CrossSource?.Enabled == true)
                {
                    throw new CrossSourceRoutingException();
                }

                _logger?.LogWarning("WebSQL pushdown rejected table {Table}: data source type {Type} is not supported in pushdown.", target.FullName, tableMeta.Table.DataSourceType);
                throw new WebSqlPolicyException($"WebSQL pushdown does not support table '{target.FullName}' with data source type '{tableMeta.Table.DataSourceType}'.") { AuditDenyCode = DmlDenyCodes.UnsupportedSource };
            }

            if (!hasTableDialect || !SqlDialectMapper.IsExecutable(tableDialect))
            {
                _logger?.LogWarning("WebSQL rejected table {Table}: SQL dialect {Dialect} is not supported by WebSQL.", target.FullName, tableMeta.Table.SourceType);
                throw new WebSqlPolicyException(SqlDialectMapper.UnsupportedDialectMessage) { AuditDenyCode = DmlDenyCodes.UnsupportedSource };
            }

            if (targetDatabaseDialect == null)
            {
                targetDatabaseDialect = tableDialect;
            }
            else if (targetDatabaseDialect.Value != tableDialect)
            {
                _logger?.LogWarning(
                    "WebSQL rejected table {Table}: catalog dialect {TableDialect} does not match the data source dialect {DataSourceDialect}.",
                    target.FullName,
                    tableDialect,
                    targetDatabaseDialect.Value);
                throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.DialectMismatch);
            }

            if (targetDatabaseDialect.Value == DatabaseDialect.PostgreSql &&
                !SqlDataSourceResolver.MatchesPostgreSqlCatalogName(target, tableMeta.Identifier))
            {
                _logger?.LogWarning("WebSQL rejected table {Table}: PostgreSQL identifier case does not match the catalog entry.", target.FullName);
                throw SqlDataSourceResolver.TableDenied(target, DmlDenyCodes.TableNameConflict);
            }

            if (accessedTableSet.Add(resolvedId.ToQualifiedName()))
            {
                accessedTables.Add(resolvedId);
            }

            var identity = new TableIdentity(tableMeta.Table.SchemaName, tableMeta.Table.TableName);
            TableAccessDecision effectiveDecision;
            if (decisions.TryGetValue(identity, out var existingDecision))
            {
                // Keep the DML target write decision and safely AND-combine any later read reference to the same table identity.
                effectiveDecision = MergeDuplicateTableDecision(existingDecision, decision, tableMeta, target.FullName);
                decisions[identity] = effectiveDecision;
                decidedTableMetadata.TryAdd(identity, tableMeta);
                decidedTargets.TryAdd(identity, target);
                if (!string.IsNullOrWhiteSpace(effectiveDecision.CombinedRowFilterSql))
                {
                    tablesWithoutRls.Remove(identity);
                }
                else
                {
                    tablesWithoutRls.Add(identity);
                }
            }
            else
            {
                effectiveDecision = decision;
                decisions[identity] = decision;
                decidedTableMetadata[identity] = tableMeta;
                decidedTargets.TryAdd(identity, target);
                if (!string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql))
                {
                    ValidateRowFilterOrThrowPolicyError(decision, target.FullName);
                }
                else
                {
                    tablesWithoutRls.Add(identity);
                }
            }

            if (!isDml)
            {
                datasetFacts.Add(Autheris.Application.Sql.Tree.DatasetAccessFacts.From(resolvedId, [], effectiveDecision));
            }

            if (effectiveDecision.AppliedVirtualFilters is { Count: > 0 } applied)
            {
                // One audit key per table: the resolved qualified name (the other spellings of the same table would only multiply the record).
                virtualFilters[resolvedId.ToQualifiedName()] = applied;
            }

            if (effectiveDecision.CallerAttributes is { Count: > 0 } resolvedAttributes)
            {
                callerAttributes[resolvedId.ToQualifiedName()] = resolvedAttributes;
            }

            EnforceTableColumnReferences(target, tableMeta, effectiveDecision, metadata);
            if (!ReferenceEquals(effectiveDecision, decision) &&
                decidedTargets.TryGetValue(identity, out var primaryTarget) &&
                !primaryTarget.Equals(target))
            {
                EnforceTableColumnReferences(primaryTarget, tableMeta, effectiveDecision, metadata);
            }

            if (!isDmlTarget)
            {
                stepUpTargets.Add(new HitLStepUpTableTarget(resolvedId, effectiveDecision, tableMeta));
            }
        }

        await EnforceSqlReadStepUpAsync(enforceStepUp, user, tenantId, stepUpTargets, rawSql, ct).ConfigureAwait(false);

        // -------------------------------------------------------------
        // Stage 4: RewriteOptions Setup
        // -------------------------------------------------------------
        long maxRows = (rowLimit ?? SqlRowLimit.For(webSqlOptions))
            .Effective(metadata.HasExplicitLimit ? metadata.ExplicitLimitValue : null);

        long deliveredRowLimit = probeExtraRow && !isDml && maxRows > 0 ? maxRows : 0;
        long enforcedMaxRows = deliveredRowLimit > 0 && maxRows < long.MaxValue ? maxRows + 1 : maxRows;
        if (isDml && dmlMaxRowsCap is long cap && cap > 0)
        {
            enforcedMaxRows = enforcedMaxRows > 0 ? Math.Min(enforcedMaxRows, cap) : cap;
        }

        string? pagingUnavailable = null;
        bool bindPageOffset = false;
        bool keysetPage = false;
        long? pageOffsetVal = null;
        long maxOffset = webSqlOptions.Paging?.MaxOffset ?? 10_000;

        if (page != null)
        {
            if (isDml || metadata.StatementType != SqlStatementType.Select)
            {
                throw new SqlPagingUnsupportedException();
            }

            pagingUnavailable = WebSqlPageability.UnavailableReason(metadata);

            if (pagingUnavailable != null)
            {
                if (page.Offset > 0 || keysetSeek != null)
                {
                    throw keysetSeek != null || hasNextToken
                        ? new SqlPagingTokenInvalidException()
                        : new SqlPagingUnsupportedException();
                }
            }
            else if (keysetSeek != null)
            {
                // A keyset continuation has no offset slot: the seek predicate positions the page, the probe row still applies.
                keysetPage = true;
                enforcedMaxRows = page.Size + 1;
                deliveredRowLimit = page.Size;
            }
            else
            {
                if (page.Offset < 0 || page.Offset > maxOffset)
                {
                    throw hasNextToken
                        ? new SqlPagingTokenInvalidException()
                        : new SqlPagingUnsupportedException();
                }

                bindPageOffset = true;
                pageOffsetVal = page.Offset;
                enforcedMaxRows = page.Size + 1;
                deliveredRowLimit = page.Size;
            }
        }
        else if (keysetSeek != null)
        {
            throw new SqlPagingTokenInvalidException();
        }

        if (!targetDatabaseDialect.HasValue || !SqlDialectMapper.IsExecutable(targetDatabaseDialect.Value))
        {
            throw new WebSqlPolicyException(SqlDialectMapper.UnsupportedDialectMessage);
        }

        var clientSql = rawSql;
        (rawSql, var mvGuard) = await EnforceMetricViewGuardAsync(
            rawSql, decidedTableMetadata, decisions, targetDatabaseDialect.Value, tenantId, ct,
            plannedTableRead ? plannedMinGroupSize : null,
            plannedTableRead && plannedMetricViewRowReadEquivalent).ConfigureAwait(false);

        TargetSqlDialect targetSqlDialect = SqlDialectMapper.ToTargetDialect(targetDatabaseDialect.Value);

        var keyset = page != null && pagingUnavailable == null ? KeysetCandidateFor(decidedTableMetadata, targetSqlDialect) : null;
        if (keysetSeek != null && keyset == null)
        {
            throw new SqlPagingTokenInvalidException();
        }

        EnforceEffectiveListMaximum(clientLists, targetSqlDialect, webSqlOptions);

        // GAP-013 / governed WebSQL translates the Trino date functions (date_trunc, date_add, now, year(x).. second(x), date_part).
        IReadOnlySet<string> allowedFunctions = ApplyMetricViewAllowedFunctions(
            SqlFunctionAllowlists.WithDateTranslation(
                SqlFunctionAllowlists.Build(targetSqlDialect, webSqlOptions.AdditionalAllowedFunctions)),
            targetSqlDialect,
            decidedTableMetadata);
        if (metadata.FunctionCalls is { Count: > 0 })
        {
            // G-9: the three-argument overload; no RlsOptions bag.
            foreach (var functionName in metadata.FunctionCalls)
            {
                if (!SqlFunctionPolicy.IsFunctionAllowed(functionName, allowedFunctions, additionalDeniedFunctions: null))
                {
                    throw FunctionNotPermitted(metadata, functionName);
                }
            }
        }

        // Fail closed when the typed assembly is not wired (a DI defect, never a silent downgrade to string policies).
        var policyFactory = _policyFactory ?? throw new SqlCompileConfigurationException();

        var input = new GovernedPolicyInput(effectiveDataSourceName, tenantId, decisions, tablesWithoutRls, GovernedSubqueryStrategy.Correlated)
        {
            Metadata = decidedTableMetadata,
            ConnectionKey = connectionKey,
            WritePermit = writePermit,
            MetricViewInternalCountColumn = mvGuard.InternalCountMeasureColumn,
            PrincipalCacheKey = GovernancePolicyFactory.ComputePrincipalCacheKey(user)
        };

        var policy = await policyFactory.CreateAsync(input, ct).ConfigureAwait(false);
        var request = CreateCompileRequest(policy, decidedTargets, targetSqlDialect, webSqlOptions, isDml, enforcedMaxRows, allowedFunctions, clientLists, clientNulls, gatewayLikePatternParameters, bindPageOffset, pageOffsetVal, maxOffset, keyset, keysetSeek,
            _dataSourceResolver.ResolveConnectionOptions(effectiveDataSourceName)?.SqlServerVersion);

        // -------------------------------------------------------------
        // Stage 5: Compile (Security invariant 2). Engine exceptions propagate unwrapped: SqlCompilerErrorMapper maps them to
        // stable codes with fixed messages at every error surface, and no Exception.Message is copied into a new exception.
        // -------------------------------------------------------------
        CompiledSql compiled;
        try
        {
            compiled = CompileStatement(rawSql, request, ct, ReferenceEquals(clientSql, rawSql));
        }
        catch (Exception ex) when (ex is TrinoSqlEngine.Ast.Security.RowPolicyExpressionRejectedException
            or TrinoSqlEngine.Ast.Security.WholeRowReferenceException)
        {
            // an unresolvable column reference (or a table/alias name used like a column on a masked/denied table) must not answer with
            // the guard's own code (see UnresolvedColumnAnswer); any other cause keeps it
            var answer = UnresolvedColumnAnswer(rawSql, ReferenceEquals(clientSql, rawSql), metadata.StatementType == SqlStatementType.Select && !isDml,
                distinctCatalogs.Count, targetSqlDialect, decisions, decidedTableMetadata);
            if (answer is null)
            {
                throw;
            }

            throw answer;
        }

        bool allowStatementText = _options.Value.Logging?.AllowStatementText ?? true;
        if (_options.Value.Logging?.LogGeneratedSql == true && allowStatementText && _logger != null && _logger.IsEnabled(LogLevel.Debug))
        {
            if (SqlTextScrubber.TryScrub(compiled.Sql, targetDatabaseDialect.Value, out var scrubbed, out var queryHash))
            {
                _logger.LogDebug("GovernedSqlExecutionService: Compiled secured SQL [{QueryHash}]: {StatementText}", queryHash, scrubbed);
            }
        }

        IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>? indexHints = metadata.StatementType == SqlStatementType.Select && !isDml
            ? EstimateQueryIndexHints(metadata, rowLimit, webSqlOptions, decidedTableMetadata, decisions)
            : null;

        var maskedAudit = decisions.Values.SelectMany(d => d.MaskedColumnsAudit).ToList();
        return new GovernedRewrite(compiled, accessedTables, effectiveDataSourceName, deliveredRowLimit, virtualFilters, callerAttributes, metadata, pagingUnavailable, bindPageOffset, indexHints, dmlMaxRowsCap, maskedAudit, mvGuard.HiddenCountColumnAlias, mvGuard.EffectiveMinGroupSize, datasetFacts,
            BuildColumnProbe(rawSql, metadata.StatementType == SqlStatementType.Select && !isDml, distinctCatalogs.Count, decisions, decidedTableMetadata), keysetPage);
    }
}
