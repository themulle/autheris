namespace Autheris.Application.Mcp.Services;

using Autheris.Application.Tenancy;
using System;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Services;
using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Docs.Interfaces;
using Autheris.Application.Events;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Diagnostics;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Tools;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Events;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Enterprise Guardrail engine enforcing zero-trust data protection, access decision point enforcement,
/// automated PII scrubbing, token budgeting, and SHA-256 tamper-evident
/// audit logging on all data supplied to AI agents via the Model Context Protocol (MCP).
/// </summary>
public sealed partial class AiDataGuardrailService : IAiDataGuardrailService
{
    private readonly IMcpToolRegistry _toolRegistry;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<AiDataGuardrailService> _logger;
    private readonly IMcpQueryExecutor? _queryExecutor;
    private readonly IConsentRepository? _consentRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly Autheris.Application.Policy.Pdp.IAccessDecisionPoint _decisionPoint;
    private readonly ITableMetadataRepository? _tableMetadataRepository;
    private readonly ISemanticPromptGuardrail _promptGuardrail;
    private readonly IGoldenQueryService? _goldenQueryService;
    private readonly IGraphQlCatalogMap? _graphQlCatalogMap;
    private readonly IAccessPlanningService? _accessPlanningService;
    private readonly IDocSearchService? _docSearchService;
    private readonly IUniversalDocStore? _docStore;
    private readonly IGatewayEventBus? _eventBus;
    private readonly TrinoSqlEngine.ISqlEngine? _sqlEngine;
    private readonly IReadPathSwitches? _switches;
    private readonly Autheris.Application.Governance.Interfaces.IDatasetCatalogAdminService? _datasetCatalogAdmin;
    private readonly Autheris.Application.Procedures.Interfaces.IProcedureRegistry? _procedureRegistry;
    private readonly Autheris.Application.Catalog.Semantic.ISemanticCatalogService? _semanticCatalog;
    private readonly Autheris.Application.Catalog.Interfaces.ICatalogVisibilityService? _catalogVisibility;
    private readonly Autheris.Application.Docs.Interfaces.IDocIndexReadiness? _docIndexReadiness;
    private readonly Autheris.Application.Docs.Services.IDocLinkCallerView? _docLinkReader;
    private readonly Autheris.Application.Audit.IAuditWriter? _auditWriter;
    private readonly IProtectionSnapshotProvider? _protectionProvider;
    private readonly TimeProvider _timeProvider;
    private readonly Autheris.Application.Security.IHitLStepUpEnforcer _stepUpEnforcer;
    private readonly Autheris.Application.Security.IHitLStepUpTicketContext? _stepUpTicketContext;
    private readonly Autheris.Application.Analytics.ISemanticMetricAccessEvaluator? _semanticMetricAccess;
    private readonly Autheris.Application.DataSources.IDataSourceOptionsResolver? _liveEnablement;
    private readonly IOptions<Autheris.Application.Catalog.Services.CatalogDiscoveryOptions>? _discoveryOptions;

    private static readonly TimeSpan DefaultRegexTimeout = TimeSpan.FromMilliseconds(250);
    private static readonly Regex EmailRegex = new(@"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking, DefaultRegexTimeout);
    // MCP-10: ISO 13616 structure (letters allowed in the BBAN, any case); candidates are confirmed with the mod-97 check.
    private static readonly Regex IbanRegex = new(@"\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b", RegexOptions.Compiled | RegexOptions.IgnoreCase, DefaultRegexTimeout);
    private static readonly Regex GdprArt9Regex = new(@"""(healthCondition|diagnosis|medicalRecord|biometricData|geneticMarker|religiousAffiliation|politicalBelief)""\s*:\s*""([^""]+)""", RegexOptions.Compiled | RegexOptions.IgnoreCase, DefaultRegexTimeout);

    public AiDataGuardrailService(
        IMcpToolRegistry toolRegistry,
        IOptions<GatewayOptions> options,
        ILogger<AiDataGuardrailService> logger,
        IAuditLogRepository auditLogRepository,
        IMcpQueryExecutor? queryExecutor = null,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint? decisionPoint = null,
        ITableMetadataRepository? tableMetadataRepository = null,
        ISemanticPromptGuardrail? promptGuardrail = null,
        IGoldenQueryService? goldenQueryService = null,
        IHitLStepUpApprovalService? stepUpApprovalService = null,
        IGraphQlCatalogMap? graphQlCatalogMap = null,
        IConsentRepository? consentRepository = null,
        IAccessPlanningService? accessPlanningService = null,
        IDocSearchService? docSearchService = null,
        IUniversalDocStore? docStore = null,
        IGatewayEventBus? eventBus = null,
        TrinoSqlEngine.ISqlEngine? sqlEngine = null,
        IReadPathSwitches? switches = null,
        Autheris.Application.Governance.Interfaces.IDatasetCatalogAdminService? datasetCatalogAdmin = null,
        Autheris.Application.Procedures.Interfaces.IProcedureRegistry? procedureRegistry = null,
        Autheris.Application.Catalog.Semantic.ISemanticCatalogService? semanticCatalog = null,
        Autheris.Application.Catalog.Interfaces.ICatalogVisibilityService? catalogVisibility = null,
        Autheris.Application.Docs.Interfaces.IDocIndexReadiness? docIndexReadiness = null,
        Autheris.Application.Audit.IAuditWriter? auditWriter = null,
        Autheris.Application.Docs.Services.IDocLinkCallerView? docLinkReader = null,
        TimeProvider? timeProvider = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        Autheris.Application.Security.IHitLStepUpEnforcer? stepUpEnforcer = null,
        Autheris.Application.Security.IHitLStepUpTicketContext? stepUpTicketContext = null,
        Autheris.Application.Analytics.ISemanticMetricAccessEvaluator? semanticMetricAccess = null,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? liveEnablement = null,
        IOptions<Autheris.Application.Catalog.Services.CatalogDiscoveryOptions>? discoveryOptions = null)
    {
        _discoveryOptions = discoveryOptions;
        _liveEnablement = liveEnablement;
        _stepUpTicketContext = stepUpTicketContext;
        _semanticMetricAccess = semanticMetricAccess;
        _docLinkReader = docLinkReader;
        _toolRegistry = toolRegistry ?? throw new ArgumentNullException(nameof(toolRegistry));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _auditLogRepository = auditLogRepository ?? throw new ArgumentNullException(nameof(auditLogRepository));
        _queryExecutor = queryExecutor;
        _decisionPoint = decisionPoint ?? throw new ArgumentNullException(nameof(decisionPoint));
        _tableMetadataRepository = tableMetadataRepository;
        _promptGuardrail = promptGuardrail ?? new SemanticPromptGuardrail();
        _goldenQueryService = goldenQueryService;
        _graphQlCatalogMap = graphQlCatalogMap;
        _consentRepository = consentRepository;
        _accessPlanningService = accessPlanningService;
        _docSearchService = docSearchService;
        _docStore = docStore;
        _eventBus = eventBus;
        _sqlEngine = sqlEngine;
        _switches = switches;
        _datasetCatalogAdmin = datasetCatalogAdmin;
        _procedureRegistry = procedureRegistry;
        _semanticCatalog = semanticCatalog;
        _catalogVisibility = catalogVisibility;
        _docIndexReadiness = docIndexReadiness;
        _auditWriter = auditWriter;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _protectionProvider = protectionProvider;
        _stepUpEnforcer = stepUpEnforcer ?? new Autheris.Application.Security.HitLStepUpEnforcer(
            options,
            stepUpApprovalService,
            protectionProvider,
            tableMetadataRepository);
    }

    /// <summary>Closed tag set for <c>autheris_disabled_path_requests_total</c> (no tool names, no ids).</summary>
    private static string DisabledPathTag(string reason) => reason switch
    {
        ReadPathSwitches.ListedReason => "mcp_listed",
        nameof(McpToolGroup.Catalog) => "mcp_catalog",
        nameof(McpToolGroup.Api) => "mcp_api",
        nameof(McpToolGroup.Access) => "mcp_access",
        _ => "mcp_query"
    };

    // Canonical caller class (never role strings): only the global administrator skips the catalog visibility check. The catalog owner
    // (default-tenant GovernanceAdmin) keeps it, because it drops other tenants' virtual tables and semantic models (DT-SC-08); a
    // tenant-scoped administrator is confined by it, a GovernanceAdmin without a resolvable tenant is no administrator.
    private bool IsUnrestrictedCatalogCaller(McpSessionContext session) =>
        CallerScopeResolver.Resolve(McpProtocolHandler.BuildPrincipalFromSession(session), TenantResolver.EffectiveDefaultOf(_options.Value.Tenancy))
            == CallerScope.Global;

    public async ValueTask<McpToolCallResult> ExecuteToolWithGuardrailAsync(
        McpToolCallRequest request,
        McpSessionContext sessionContext,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(sessionContext);

        using var activity = McpDiagnostics.ActivitySource.StartActivity($"gen_ai.tool {request.ToolName}", ActivityKind.Internal);
        if (activity != null)
        {
            activity.SetTag(McpDiagnostics.GenAiSystemKey, "autheris_mcp");
            activity.SetTag(McpDiagnostics.GenAiOperationNameKey, "tool_execution");
            activity.SetTag(McpDiagnostics.GenAiToolNameKey, request.ToolName);
            activity.SetTag(McpDiagnostics.GenAiToolCallIdKey, sessionContext.SessionId);
            activity.SetTag(McpDiagnostics.GenAiClientIdKey, sessionContext.ServicePrincipalId);
            var inputTokens = Math.Max(1, (request.ArgumentsJson?.Length ?? 0) / 4);
            activity.SetTag(McpDiagnostics.GenAiUsageInputTokensKey, inputTokens);
            McpDiagnostics.RecordTokenUsage(inputTokens, "input", request.ToolName);
        }

        var tool = _toolRegistry.FindTool(request.ToolName);
        var excludedByEffectiveSet = false;
        if (tool != null && sessionContext.IsReadOnly && McpDatasetTools.IsHiddenFromReadOnlySession(tool.Name))
        {
            tool = null;
        }
        else if (tool != null && sessionContext.EffectiveSwitches is { } effectiveSwitches && !effectiveSwitches.IsToolEnabled(tool.Name))
        {
            tool = null;
            excludedByEffectiveSet = true;
        }

        if (tool == null)
        {
            activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
            McpDiagnostics.RecordGuardrailVerdict("deny", request.ToolName, false, false);
            _logger.LogWarning("AI Agent attempted to call unauthorized or unknown MCP tool '{ToolName}'.", request.ToolName);
            // 115 C-115-4: the internal audit row names the switch behind the denial; the caller-visible result below is
            // byte-identical to the one for a name that never existed. Only names a switch really closed get a reason and a count.
            var disabledReason = excludedByEffectiveSet ? null : _switches?.DisabledReason(request.ToolName);
            var denyDetails = $"Tool '{request.ToolName}' is not registered or allowed.";
            if (disabledReason is not null)
            {
                denyDetails = $"Tool '{request.ToolName}' is not registered or allowed. Tool disabled by configuration ({disabledReason}).";
                GatewayDiagnostics.DisabledPathRequestCounter.Add(1, new KeyValuePair<string, object?>("path", DisabledPathTag(disabledReason)));
            }

            await RecordAuditEventAsync(request.ToolName, sessionContext, "DENY", denyDetails, false, false, 0, cancellationToken).ConfigureAwait(false);
            return McpToolError.Fail(McpErrorCodes.ToolNotAvailable);
        }

        // The admin-role check precedes the input guardrail: an unknown tool and a hidden admin tool answer alike, with or without
        // injection text in the arguments.
        if (McpAdminTools.IsAdminTool(tool.Name) && !McpAdminTools.CanUseAdminTools(sessionContext, _options.Value.IsMcpAuthBypassed))
        {
            activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
            McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
            await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", $"Tool execution denied: Admin tool '{tool.Name}' requires the ClusterAdmin role (and a read/write session).", false, false, 0, cancellationToken).ConfigureAwait(false);
            return McpToolError.Fail(McpErrorCodes.ToolNotAvailable);
        }

        var promptEvaluation = _promptGuardrail.EvaluatePrompt(request.ToolName, request.ArgumentsJson);

        // A tool whose caller-specific denial answers TOOL_NOT_AVAILABLE (a curated tool) is blocked by the input guardrail only after
        // its target gates, so an injection text cannot tell a tool the caller may not use from a name that does not exist.
        var deferPromptBlock = !promptEvaluation.IsAllowed && !McpDocTools.IsDocTool(tool.Name) && !McpAdminTools.IsAdminTool(tool.Name)
            && McpErrorCodes.TargetDeniedCode(tool.Name) == McpErrorCodes.ToolNotAvailable;
        if (!promptEvaluation.IsAllowed && !deferPromptBlock)
        {
            return await DenyByPromptGuardAsync(activity, request, sessionContext, promptEvaluation, cancellationToken).ConfigureAwait(false);
        }

        if (McpAdminTools.IsAdminTool(tool.Name))
        {
            if (_accessPlanningService != null)
            {
                var adminResult = await McpAdminTools.ExecuteAdminToolAsync(tool.Name, request.ArgumentsJson ?? "{}", sessionContext, _accessPlanningService, _datasetCatalogAdmin, cancellationToken).ConfigureAwait(false);

                // Every admin tool call leaves an MCP_TOOL_EXECUTION row, the successful (mutating) ones included. The details are fixed
                // texts: the arguments can carry secrets (inline datasource credentials) and the error is already a fixed message.
                var adminVerdict = adminResult.IsSuccess ? "allow" : "deny";
                activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, adminVerdict);
                McpDiagnostics.RecordGuardrailVerdict(adminVerdict, tool.Name, false, false);
                await RecordAuditEventAsync(
                    tool.Name,
                    sessionContext,
                    adminResult.IsSuccess ? "ALLOW" : "DENY",
                    adminResult.IsSuccess
                        ? $"Admin tool '{tool.Name}' executed by a cluster administrator."
                        : $"Admin tool '{tool.Name}' was rejected: {adminResult.ErrorMessage ?? "ERROR"}",
                    false,
                    false,
                    Math.Max(1, (adminResult.ContentJson?.Length ?? 0) / 4),
                    cancellationToken).ConfigureAwait(false);
                return adminResult.IsSuccess ? adminResult : McpToolError.FailAdmin(adminResult.ErrorMessage);
            }
            else
            {
                activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                await RecordAuditEventAsync(
                    tool.Name,
                    sessionContext,
                    "DENY",
                    $"Admin tool '{tool.Name}' is unavailable because no access planning service is configured.",
                    false,
                    false,
                    0,
                    cancellationToken).ConfigureAwait(false);
                return McpToolError.Fail(McpErrorCodes.ToolNotAvailable);
            }
        }

        if (McpDocTools.IsDocTool(tool.Name))
        {
            var rawDocJson = await McpDocTools.ExecuteDocToolAsync(tool.Name, request.ArgumentsJson ?? "{}", _docSearchService, _docStore, sessionContext, _auditWriter, _docIndexReadiness, _docLinkReader, cancellationToken).ConfigureAwait(false);
            bool docWasMasked = false;
            string scrubbedDocJson = !_options.Value.IsMcpUnmaskedAllowed ? ScrubPiiAndSensitiveData(rawDocJson, out docWasMasked) : rawDocJson;
            bool isError = TryGetExecutorError(rawDocJson, out var docErr);
            if (!isError)
            {
                scrubbedDocJson = await InspectOutputAsync(tool.Name, scrubbedDocJson, sessionContext, cancellationToken, m => docWasMasked |= m).ConfigureAwait(false);
            }

            // MCP-08: doc tools run under the same per-call token budget as dataset tools.
            scrubbedDocJson = ApplyTokenBudget(tool.Name, scrubbedDocJson, out var docTokens, out var docTruncated, out var docBudgetFailed, out _);
            await RecordAuditEventAsync(tool.Name, sessionContext, isError ? "DENY" : "ALLOW",
                isError ? $"Doc tool returned error ({docErr ?? "ERROR"})." : "Document MCP tool executed successfully under AI guardrails.",
                docWasMasked, docTruncated, docTokens, cancellationToken).ConfigureAwait(false);
            var docFailed = isError || docBudgetFailed;
            var docContent = isError ? McpToolError.Normalize(rawDocJson) : scrubbedDocJson;
            return new McpToolCallResult(IsSuccess: !docFailed, ContentJson: docContent, ErrorMessage: docFailed ? docContent : null, EstimatedTokens: docTokens, IsMasked: docWasMasked, TruncatedDueToBudget: docTruncated);
        }

        // Short dataset names (products.<schema>.<name>, semantic.<model>, a bare model name) are put into their catalog form of the session
        // tenant once, so the target gates below and the executor decide on the same object.
        var expandedArguments = McpDatasetNameArguments.Expand(request.ArgumentsJson, sessionContext.TenantId);
        if (!ReferenceEquals(expandedArguments, request.ArgumentsJson))
        {
            request = request with { ArgumentsJson = expandedArguments! };
        }

        if (string.Equals(tool.Name, McpDatasetTools.SampleRows, StringComparison.OrdinalIgnoreCase))
        {
            if (!McpDatasetTools.TryGetStringArgument(request.ArgumentsJson, "dataset", out var dsArg) || string.IsNullOrWhiteSpace(dsArg))
            {
                return McpToolError.Fail(McpErrorCodes.InvalidParams, "Missing or invalid required argument 'dataset'.");
            }
        }

        string? sqlSyntaxError = null;
        Exception? sqlFailure = null;
        IReadOnlyList<TableIdentifier>? resolvedTables;
        bool unresolvedDescribeGraphQlField = false;
        string? querySqlProcedureName = null;
        bool isQuerySqlProcedureCall = false;
        // The compact describe names one or more datasets (dataset, datasets); its targets are resolved like every batch below.
        if (string.Equals(tool.Name, McpDatasetTools.DescribeDataset, StringComparison.OrdinalIgnoreCase) &&
            !McpDatasetTools.IsCompactDescribe(tool.Name, request.ArgumentsJson))
        {
            bool hasDataset = McpDatasetTools.TryGetStringArgument(request.ArgumentsJson, "dataset", out var dsArg) && !string.IsNullOrWhiteSpace(dsArg);
            bool hasGraphQlField = McpDatasetTools.TryGetStringArgument(request.ArgumentsJson, "graphQlField", out var gqlArg) && !string.IsNullOrWhiteSpace(gqlArg);
            bool hasSqlName = McpDatasetTools.TryGetStringArgument(request.ArgumentsJson, "sqlName", out var sqlArg) && !string.IsNullOrWhiteSpace(sqlArg);
            int provided = (hasDataset ? 1 : 0) + (hasGraphQlField ? 1 : 0) + (hasSqlName ? 1 : 0);
            if (provided > 1)
            {
                return McpToolError.Fail(McpErrorCodes.InvalidParams, "Invalid arguments: specify only one of 'dataset', 'graphQlField', or 'sqlName'.");
            }
            if (provided == 0)
            {
                return McpToolError.Fail(McpErrorCodes.InvalidParams, "Missing or invalid required argument 'dataset', 'graphQlField', or 'sqlName'.");
            }

            if (hasSqlName)
            {
                resolvedTables = McpDatasetCatalog.TryParseDatasetId(sqlArg, out var sqlTableId)
                    ? [sqlTableId]
                    : null;
            }
            else if (hasGraphQlField)
            {
                var target = _graphQlCatalogMap is null
                    ? null
                    : await _graphQlCatalogMap.ResolveRootFieldAsync(gqlArg!, SessionTenant(sessionContext), cancellationToken).ConfigureAwait(false);
                if (target is { } tableId)
                {
                    resolvedTables = [tableId];
                }
                else if (_options.Value.IsMcpAuthBypassed || McpDatasetTools.IsBriefRequested(request.ArgumentsJson))
                {
                    // Unknown and invisible GraphQL fields must behave identically on the value-free/bypassed path.
                    resolvedTables = null;
                    unresolvedDescribeGraphQlField = true;
                }
                else
                {
                    activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                    McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                    await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", "Access denied by access policy: DEFAULT_DENY", false, false, 0, cancellationToken).ConfigureAwait(false);
                    return McpToolError.Fail(McpErrorCodes.TargetDeniedCode(tool.Name));
                }
            }
            else
            {
                resolvedTables = await ParseTablesFromToolAsync(tool, request.ArgumentsJson, _sqlEngine, _options.Value.WebSql?.DefaultDataSourceName, cancellationToken).ConfigureAwait(false);
            }
        }
        else if (string.Equals(tool.Name, McpDatasetTools.QueryGraphQl, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(tool.Name, "simulate_query", StringComparison.OrdinalIgnoreCase))
        {
            resolvedTables = await ResolveGraphQlTablesAsync(request.ArgumentsJson, SessionTenant(sessionContext), cancellationToken).ConfigureAwait(false);
        }
        else if (string.Equals(tool.Name, McpDatasetTools.QuerySql, StringComparison.OrdinalIgnoreCase))
        {
            var sql = McpDatasetTools.TryGetStringArgument(request.ArgumentsJson, "sql", out var s) ? s : null;
            if (string.IsNullOrWhiteSpace(sql))
            {
                return McpToolError.Fail(McpErrorCodes.InvalidParams, "Missing required argument 'sql'.");
            }

            if (Autheris.Application.Procedures.Services.WebSqlProcedureCallParser.IsCallStatement(sql))
            {
                isQuerySqlProcedureCall = true;
                if (!TryValidateQuerySqlProcedureParameters(request.ArgumentsJson, out var parsedParameters, out var parameterError))
                {
                    activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                    McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                    await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", "Query parameter validation failed for governed procedure CALL.", false, false, 0, cancellationToken).ConfigureAwait(false);
                    return parameterError!;
                }

                if (!Autheris.Application.Procedures.Services.WebSqlProcedureCallParser.TryParse(sql, out var parsedCall, out var parseError) || parsedCall is null)
                {
                    resolvedTables = null;
                    sqlSyntaxError = parseError ?? Autheris.Application.Procedures.Services.WebSqlProcedureCallParser.InvalidCallSyntaxMessage;
                    sqlFailure = null;
                }
                else if (!_options.Value.SqlEndpoints.Procedures.Enabled || _procedureRegistry is null)
                {
                    activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                    McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                    await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", "Governed procedure CALL denied: SQL procedure endpoints are disabled.", false, false, 0, cancellationToken).ConfigureAwait(false);
                    return McpToolError.Fail(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.PolicyDenied);
                }
                else if (!TryValidateQuerySqlProcedurePlaceholders(parsedCall, parsedParameters, out var bindError))
                {
                    activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                    McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                    await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", "Procedure argument binding validation failed for governed procedure CALL.", false, false, 0, cancellationToken).ConfigureAwait(false);
                    return bindError!;
                }
                else
                {
                    querySqlProcedureName = parsedCall.ProcedureName;
                    resolvedTables = [new TableIdentifier("procedure", "dbo", querySqlProcedureName.ToLowerInvariant())];
                }
            }
            else
            {
                // The tables resolve against the data source the executor will use: the canonical name of an allowed explicit source, else the default.
                var tableSource = _options.Value.WebSql?.DefaultDataSourceName;
                if (McpDatasetTools.TryGetStringArgument(request.ArgumentsJson, "dataSource", out var requestedSource)
                    && !string.IsNullOrWhiteSpace(requestedSource))
                {
                    if (!Autheris.Domain.Common.TenantId.TryParse(sessionContext.TenantId, out var sourceTenant)
                        || !new Autheris.Application.Sql.Services.SqlDataSourceResolver(_options, liveEnablement: _liveEnablement).TryResolveAllowedDataSource(requestedSource, sourceTenant, out var canonicalSource))
                    {
                        activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                        McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                        await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", Autheris.Application.Sql.Services.SqlDataSourceResolver.DataSourceNotEnabledMessage, false, false, 0, cancellationToken).ConfigureAwait(false);
                        // The same answer POST /api/v1/sql gives for an unknown, disallowed or tenant-disallowed source; the name is never echoed.
                        return McpToolError.FailSql(new Autheris.Application.Sql.WebSqlPolicyException(Autheris.Application.Sql.Services.SqlDataSourceResolver.DataSourceNotEnabledMessage));
                    }

                    tableSource = canonicalSource;
                }

                if (Autheris.Application.Sql.Services.TrinoMetadataQueryHandler.IsShowFunctions(sql) &&
                    !McpDatasetTools.HasArgument(request.ArgumentsJson, "view"))
                {
                    // The whole statement is SHOW FUNCTIONS: it reads no table, and the executor answers it under the caller's principal
                    // with the WebSQL source visibility (an unknown, invisible or not enabled source gets the one fixed denial there).
                    resolvedTables = [McpDataTargetResolver.SqlShowFunctions];
                }
                else
                {
                    var (tables, syntaxErr, failure) = await McpDataTargetResolver.TryResolveSqlTablesWithFailureAsync(sql, _sqlEngine, tableSource, cancellationToken).ConfigureAwait(false);
                    if (syntaxErr is null && tables is [var only] && only.Equals(McpDataTargetResolver.SqlNoTable))
                    {
                        // Decided from the parse alone (no catalog read): the same answer POST /api/v1/sql gives, with its fixed way out.
                        activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                        McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                        await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", "Statement without a table refused.", false, false, 0, cancellationToken).ConfigureAwait(false);
                        return McpToolError.FailSql(new Autheris.Application.Sql.WebSqlTablelessStatementException());
                    }

                    resolvedTables = tables;
                    sqlSyntaxError = syntaxErr;
                    sqlFailure = failure;
                }
            }
        }
        else if (string.Equals(tool.Name, McpDatasetTools.SubmitQueryJob, StringComparison.OrdinalIgnoreCase))
        {
            // The job runs the statement later on the default data source: its tables are resolved and gated now, before a job exists.
            var sql = McpDatasetTools.TryGetStringArgument(request.ArgumentsJson, "sql", out var s) ? s : null;
            if (string.IsNullOrWhiteSpace(sql))
            {
                return McpToolError.Fail(McpErrorCodes.InvalidParams, "Missing required argument 'sql'.");
            }

            if (Autheris.Application.Procedures.Services.WebSqlProcedureCallParser.IsCallStatement(sql))
            {
                return McpToolError.Fail(McpErrorCodes.InvalidParams, "submit_query_job runs a SELECT query; CALL statements are not accepted.");
            }

            var (tables, syntaxErr, failure) = await McpDataTargetResolver.TryResolveSqlTablesWithFailureAsync(
                sql, _sqlEngine, _options.Value.WebSql?.DefaultDataSourceName, cancellationToken).ConfigureAwait(false);
            resolvedTables = tables;
            sqlSyntaxError = syntaxErr;
            sqlFailure = failure;
        }
        else
        {
            resolvedTables = await ParseTablesFromToolAsync(tool, request.ArgumentsJson, _sqlEngine, _options.Value.WebSql?.DefaultDataSourceName, cancellationToken).ConfigureAwait(false);
        }

        // A short product name in a statement names the product object of the session tenant (as the WebSQL router resolves it).
        if (resolvedTables is { Count: > 0 } && Autheris.Domain.Common.TenantId.TryParse(sessionContext.TenantId, out var targetTenant))
        {
            resolvedTables = ExpandShortNames(resolvedTables, targetTenant);

            // A semantic statement (FROM semantic.<model>) is decided on the session tenant's semantic model, as the WebSQL semantic route
            // resolves it; the tenant schema is never taken from the request.
            if (string.Equals(tool.Name, McpDatasetTools.QuerySql, StringComparison.OrdinalIgnoreCase) &&
                McpDatasetTools.TryGetStringArgument(request.ArgumentsJson, "sql", out var semanticSql) &&
                Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.IsSemanticQuery(semanticSql))
            {
                resolvedTables = ExpandSemanticSqlReferences(resolvedTables, _options.Value.WebSql?.DefaultDataSourceName, targetTenant);
            }
        }

        if (string.Equals(sqlSyntaxError, McpDataTargetResolver.ConstructNotSupportedMarker, StringComparison.Ordinal))
        {
            // identical text for every table state (existing, forbidden, unknown); fixed message, no request text.
            var constructMessage = $"{TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.ConstructNotSupported}: " +
                                   TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.ConstructNotSupported);
            activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
            McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
            await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", constructMessage, false, false, 0, cancellationToken).ConfigureAwait(false);
            return McpToolError.Fail(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.ConstructNotSupported);
        }

        if (sqlSyntaxError != null)
        {
            activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
            McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
            _logger.LogWarning("SQL syntax error in MCP tool '{ToolName}': target data table could not be resolved: {Error}", tool.Name, sqlSyntaxError);
            await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", $"SQL_SYNTAX_ERROR: target data table could not be resolved: {sqlSyntaxError}", false, false, 0, cancellationToken).ConfigureAwait(false);
            return McpToolError.FailSql(sqlFailure);
        }

        bool isSelfAccessTool = string.Equals(tool.Name, McpDatasetTools.DescribeMyAccess, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(tool.Name, McpDatasetTools.AnalyzeQuery, StringComparison.OrdinalIgnoreCase);

        if (resolvedTables == null && !isSelfAccessTool && !unresolvedDescribeGraphQlField &&
            (tool.Name.StartsWith("query_", StringComparison.OrdinalIgnoreCase) || !string.IsNullOrWhiteSpace(tool.TargetGraphQLOperation) || McpDatasetTools.IsDatasetTool(tool.Name)))
        {
            activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
            McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
            _logger.LogWarning("Zero-Trust Fail-Closed: Could not determine target table for MCP tool '{ToolName}'. Denying automated AI agent execution.", tool.Name);
            await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", "Unresolvable target table for data access tool (fail-closed).", false, false, 0, cancellationToken).ConfigureAwait(false);
            return McpToolError.Fail(McpErrorCodes.TargetDeniedCode(tool.Name));
        }

        var deniedTargetCode = isQuerySqlProcedureCall ? McpErrorCodes.ResourceNotFound : McpErrorCodes.TargetDeniedCode(tool.Name);
        var readsThroughUnderlyingTables = ReadsThroughUnderlyingTables(tool) || isQuerySqlProcedureCall;
        var decisionsByTable = new Dictionary<TableIdentifier, TableAccessDecision>();
        var metadataByTable = new Dictionary<TableIdentifier, TableMetadata>();

        IReadOnlyList<TableIdentifier> abacTables = resolvedTables ?? [new TableIdentifier("mcp", "tool", tool.Name.ToLowerInvariant())];
        foreach (var effectiveTable in abacTables)
        {
            bool isSchemaTool = _options.Value.IsMcpAuthBypassed &&
                (string.Equals(tool.Name, "get_golden_queries", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(effectiveTable.Domain, "governance", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(effectiveTable.Domain, "catalog", StringComparison.OrdinalIgnoreCase));

            // The one decision point decides every disclosed table of a data tool (pseudo targets of tools without a data table are not objects;
            // call_procedure, query_metrics and governed query_sql CALL statements are decided on the real tables behind the call below).
            if (resolvedTables != null && !_options.Value.IsMcpAuthBypassed && !isSchemaTool && !readsThroughUnderlyingTables && !IsCatalogToolTarget(tool, effectiveTable) &&
                !await IsValueFreeDescribeAsync(tool, request.ArgumentsJson, sessionContext, effectiveTable, cancellationToken).ConfigureAwait(false))
            {
                var (denied, policyDecision) = await EvaluateDecisionAsync(activity, tool, sessionContext, effectiveTable, deniedTargetCode, cancellationToken).ConfigureAwait(false);
                if (denied != null)
                {
                    return denied;
                }
                decisionsByTable[effectiveTable] = policyDecision;
            }
        }

        var checksUnderlyingTables = ToolReadsDatasetRows(tool);

        // call_procedure, query_metrics and query_sql CALL: the ABAC object above is a pseudo table (procedure.dbo.<name>, the semantic catalog);
        // the inactive / metadata gate below runs on the real tables behind the call instead, failing closed if unresolvable.
        IReadOnlyList<TableIdentifier>? gatedTables = resolvedTables;
        var gatesUnderlyingTables = checksUnderlyingTables && readsThroughUnderlyingTables;
        if (gatesUnderlyingTables && !isQuerySqlProcedureCall && !_options.Value.IsMcpAuthBypassed && _semanticMetricAccess != null &&
            tool.Name.Equals(McpSemanticTools.QueryMetrics, StringComparison.OrdinalIgnoreCase))
        {
            // query_metrics is decided by the metric query path itself (ratio and derived inputs, semantic-object and metric consents,
            // owner grants, explicit Deny), so an agent reaches exactly what the caller reaches over REST and WebSQL.
            var (metricTables, metricDenied) = await DecideMetricQueryAsync(
                activity, tool, request.ArgumentsJson, sessionContext, deniedTargetCode, decisionsByTable, cancellationToken).ConfigureAwait(false);
            if (metricDenied != null)
            {
                return metricDenied;
            }

            gatedTables = metricTables;
        }
        else if (gatesUnderlyingTables)
        {
            gatedTables = isQuerySqlProcedureCall
                ? ResolveProcedureTablesByName(querySqlProcedureName, sessionContext)
                : await ResolveUnderlyingTablesAsync(tool, request.ArgumentsJson, sessionContext, cancellationToken).ConfigureAwait(false);
            if (gatedTables == null)
            {
                activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                _logger.LogWarning("Zero-Trust Fail-Closed: Could not resolve the tables behind MCP tool '{ToolName}'. Denying execution.", tool.Name);
                await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", "Tool execution denied: the tables behind the call could not be resolved (fail-closed).", false, false, 0, cancellationToken).ConfigureAwait(false);
                return McpToolError.Fail(deniedTargetCode);
            }

            // The decision point decides the real tables behind the call before dataset metadata checks.
            if (!_options.Value.IsMcpAuthBypassed)
            {
                foreach (var underlying in gatedTables)
                {
                    var (denied, policyDecision) = await EvaluateDecisionAsync(activity, tool, sessionContext, underlying, deniedTargetCode, cancellationToken).ConfigureAwait(false);
                    if (denied != null)
                    {
                        return denied;
                    }
                    decisionsByTable[underlying] = policyDecision;
                }
            }
        }

        foreach (TableIdentifier? resolvedTable in checksUnderlyingTables ? gatedTables ?? [] : [])
        {
            if (_tableMetadataRepository == null || resolvedTable == null ||
                resolvedTable.Value.Equals(McpDatasetTools.CatalogTable) ||
                resolvedTable.Value.Equals(McpDataTargetResolver.SqlShowFunctions))
            {
                continue;
            }

            TableMetadata? meta;
            var unavailable = false;
            try
            {
                meta = await _tableMetadataRepository.GetTableMetadataAsync(resolvedTable.Value, cancellationToken).ConfigureAwait(false);
            }
            catch (Autheris.Domain.Exceptions.TableNotFoundException)
            {
                // Issue #94 (M3): unavailable metadata is handled like an inactive table (fail closed, same answer).
                meta = null;
                unavailable = true;
            }

            if (meta != null)
            {
                metadataByTable[resolvedTable.Value] = meta;
            }

            // A table behind a procedure or metric without catalog metadata cannot be classified: same answer as an inactive one.
            if (unavailable || (meta == null && gatesUnderlyingTables) || (meta != null && !meta.Table.IsActive))
            {
                activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                _logger.LogWarning("Tool '{ToolName}' targets inactive table '{Table}'. Denying execution.", tool.Name, resolvedTable);
                await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", $"Tool execution denied: target table {resolvedTable} is inactive.", false, false, 0, cancellationToken).ConfigureAwait(false);
                return McpToolError.Fail(deniedTargetCode);
            }
        }

        if (deferPromptBlock)
        {
            return await DenyByPromptGuardAsync(activity, request, sessionContext, promptEvaluation, cancellationToken).ConfigureAwait(false);
        }

        var stepUpOutcome = await EnforceHitLStepUpAsync(
            activity,
            tool,
            request,
            sessionContext,
            resolvedTables,
            gatedTables,
            checksUnderlyingTables,
            decisionsByTable,
            metadataByTable,
            cancellationToken).ConfigureAwait(false);
        if (stepUpOutcome.BlockedResult != null)
        {
            return stepUpOutcome.BlockedResult;
        }

        string rawDataJson;
        bool? policyOutcome = null;
        Func<int, string?>? resumeAfter = null;
        var pageSizeCapped = false;
        var argsJson = stepUpOutcome.StrippedArgumentsJson;
        if (tool.Name.Equals("get_golden_queries", StringComparison.OrdinalIgnoreCase) && _goldenQueryService != null)
        {
            string? domain = null, tableName = null;
            try
            {
                using var argDoc = JsonDocument.Parse(argsJson);
                if (argDoc.RootElement.TryGetProperty("domain", out var dProp) && dProp.ValueKind == JsonValueKind.String) domain = dProp.GetString();
                if (argDoc.RootElement.TryGetProperty("tableName", out var tProp) && tProp.ValueKind == JsonValueKind.String) tableName = tProp.GetString();
            }
            catch (JsonException) { }

            var isMcpAuthBypassed = _options.Value.IsMcpAuthBypassed;
            bool isAdmin = IsUnrestrictedCatalogCaller(sessionContext);
            IReadOnlyList<GoldenQuery> queries;
            Autheris.Domain.Common.TenantId? callerTenant = Autheris.Domain.Common.TenantId.TryParse(sessionContext.TenantId, out var parsedTenant) && !Autheris.Domain.Common.TenantId.IsReserved(parsedTenant) ? parsedTenant : (Autheris.Domain.Common.TenantId?)null;

            if (isMcpAuthBypassed || isAdmin)
            {
                // MCP-15: a null predicate still keeps the per-request cap.
                var candidateSet = await _goldenQueryService.GetCandidateQueriesAsync(callerTenant, domain, tableName, cancellationToken).ConfigureAwait(false);
                queries = candidateSet.HasKnownCandidates && candidateSet.Queries.Count == 0
                    ? Array.Empty<GoldenQuery>()
                    : await _goldenQueryService.GetGoldenQueriesAsync(GoldenQueryReadContext.AllVisible(callerTenant), domain, tableName, cancellationToken).ConfigureAwait(false);
            }
            else if (_consentRepository != null)
            {
                // The candidate entries come first: no candidate means no catalog read and no access decision at all.
                var candidateSet = await _goldenQueryService.GetCandidateQueriesAsync(callerTenant, domain, tableName, cancellationToken).ConfigureAwait(false);
                queries = candidateSet.HasKnownCandidates && candidateSet.Queries.Count == 0
                    ? Array.Empty<GoldenQuery>()
                    : await ReadVisibleGoldenQueriesAsync(sessionContext, callerTenant, domain, tableName, candidateSet, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                // MCP-15: fail closed - without a consent repository visibility cannot be evaluated (this also covers the anonymous client).
                queries = Array.Empty<GoldenQuery>();
            }

            rawDataJson = JsonSerializer.Serialize(new { tenantId = sessionContext.TenantId, contentNotice = McpDocTools.UntrustedContentNotice, queries });
        }
        else if (_queryExecutor != null)
        {
            using var maskingScope = McpResultMasking.Begin();
            using var continuationScope = McpRowContinuation.Begin();
            rawDataJson = await _queryExecutor.ExecuteOperationAsync(tool, argsJson, sessionContext, cancellationToken).ConfigureAwait(false);
            policyOutcome = maskingScope.Outcome;
            resumeAfter = continuationScope.ResumeAfter;
            pageSizeCapped = continuationScope.PageSizeCapped;
        }
        else
        {
            rawDataJson = GenerateRawToolResponse(tool, argsJson, sessionContext.TenantId);
        }

        bool shouldMask = !_options.Value.IsMcpUnmaskedAllowed;
        bool wasMasked = false;
        string scrubbedJson = shouldMask ? ScrubPiiAndSensitiveData(rawDataJson, out wasMasked) : rawDataJson;
        if (!shouldMask)
        {
            _logger.LogWarning("SECURITY ALERT [WARN]: AI tool execution for tool '{ToolName}' is running unmasked (warn_allow_unmasked_ai_access is ACTIVE).", tool.Name);
        }

        if (TryGetExecutorError(rawDataJson, out var errorCode))
        {
            activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
            McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, wasMasked, false);
            await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", $"Tool execution returned an error result ({errorCode ?? "UNKNOWN"}).", wasMasked, false, 0, cancellationToken).ConfigureAwait(false);
            // Only the GraphQL errors list of query_graphql is relayed; it is taken from the scrubbed copy so that masking covers it.
            var errorEnvelope = string.Equals(tool.Name, McpDatasetTools.QueryGraphQl, StringComparison.Ordinal)
                ? McpToolError.Normalize(scrubbedJson, tool.Name)
                : McpToolError.Normalize(rawDataJson);
            return new McpToolCallResult(IsSuccess: false, ContentJson: errorEnvelope, ErrorMessage: errorEnvelope, IsMasked: wasMasked || policyOutcome == true);
        }

        // A query_sql page above the output inspection budget is cut after the last whole row that fits before it is inspected; otherwise the
        // inspector replaces the tail rows and the trailing next. next then continues after the rows kept, minted for this caller (#1831).
        int? pageFitRows = null;
        if (string.Equals(tool.Name, McpDatasetTools.QuerySql, StringComparison.OrdinalIgnoreCase)
            && AgentPageFit.TryCut(scrubbedJson, SemanticPromptGuardrail.MaxInspectedChars, resumeAfter, out var pageFit, out var pageFitKept))
        {
            scrubbedJson = pageFit;
            pageFitRows = pageFitKept;
            _logger.LogInformation("Output of '{ToolName}' cut to {RowsKept} rows to stay within the inspection budget.", tool.Name, pageFitKept);
        }

        scrubbedJson = await InspectOutputAsync(tool.Name, scrubbedJson, sessionContext, cancellationToken, m => wasMasked |= m).ConfigureAwait(false);
        scrubbedJson = ApplyTokenBudget(tool.Name, scrubbedJson, out var estimatedTokens, out var truncated, out var budgetFailed, out var returnedRows, argsJson, resumeAfter);
        if (pageFitRows is { } fitRows && !budgetFailed)
        {
            truncated = true;
            returnedRows ??= fitRows;
        }

        await RecordAuditEventAsync(tool.Name, sessionContext, "ALLOW", "Tool executed successfully under AI guardrails.", wasMasked, truncated, estimatedTokens, cancellationToken, returnedRows: returnedRows).ConfigureAwait(false);

        var verdict = wasMasked ? "masked" : "allow";
        activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, verdict);
        activity?.SetTag(McpDiagnostics.GenAiGuardrailPiiDetectedKey, wasMasked);
        activity?.SetTag(McpDiagnostics.GenAiUsageOutputTokensKey, estimatedTokens);
        McpDiagnostics.RecordTokenUsage(estimatedTokens, "output", tool.Name);
        McpDiagnostics.RecordGuardrailVerdict(verdict, tool.Name, wasMasked, false);

        return new McpToolCallResult(IsSuccess: !budgetFailed, ContentJson: scrubbedJson, ErrorMessage: budgetFailed ? scrubbedJson : null, EstimatedTokens: estimatedTokens, IsMasked: wasMasked || (policyOutcome ?? (_queryExecutor != null && McpResultMasking.IsGovernedDataTool(tool))), TruncatedDueToBudget: truncated, ReturnedRows: budgetFailed ? null : returnedRows, PageSizeCapped: !budgetFailed && pageSizeCapped);
    }

    /// <summary>The audited block of a request refused by the input guardrail; the caller sees the fixed code only.</summary>
    private async ValueTask<McpToolCallResult> DenyByPromptGuardAsync(
        Activity? activity, McpToolCallRequest request, McpSessionContext sessionContext, PromptGuardrailEvaluation promptEvaluation, CancellationToken cancellationToken)
    {
        activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
        McpDiagnostics.RecordGuardrailVerdict("deny", request.ToolName, false, false);
        _logger.LogWarning("Semantic prompt injection or jailbreak detected for tool '{ToolName}': {Reason}", request.ToolName, promptEvaluation.Reason);
        await RecordAuditEventAsync(request.ToolName, sessionContext, "DENY", $"Execution blocked by prompt injection guardrail ({promptEvaluation.AttackType}): {promptEvaluation.Reason}", false, false, 0, cancellationToken).ConfigureAwait(false);

        if (_eventBus != null)
        {
            await _eventBus.PublishAsync(new SecurityAlertEvent(
                EventId: Guid.NewGuid().ToString("N"),
                AlertType: promptEvaluation.AttackType ?? "PROMPT_INJECTION",
                Severity: "HIGH",
                Details: promptEvaluation.Reason ?? "Prompt injection detected",
                SourceIp: sessionContext.ClientIp,
                UserSid: sessionContext.UserSid,
                Timestamp: DateTimeOffset.UtcNow,
                TenantId: sessionContext.TenantId), cancellationToken).ConfigureAwait(false);
        }

        return McpToolError.Fail(McpErrorCodes.RequestBlocked);
    }

    /// <summary>Audit and metric label of a resource read (the audit row names the URI where a tool call names the tool).</summary>
    internal static string ResourceAuditName(string resourceUri) => "resources/read " + resourceUri;

    /// <summary>The decision point check of one table: null when allowed, otherwise the audited deny result.</summary>
    private async ValueTask<(McpToolCallResult? DeniedResult, TableAccessDecision Decision)> EvaluateDecisionAsync(
        Activity? activity, McpToolDefinition tool, McpSessionContext sessionContext, TableIdentifier table, string deniedCode, CancellationToken cancellationToken)
    {
        var policyDecision = await DecideReadAsync(sessionContext, table, cancellationToken).ConfigureAwait(false);
        if (policyDecision.IsAllowed)
        {
            return (null, policyDecision);
        }

        return (await DenyByDecisionAsync(activity, tool, sessionContext, table, policyDecision, deniedCode, cancellationToken).ConfigureAwait(false), policyDecision);
    }

    /// <summary>The audited deny result of a decision point denial on one table.</summary>
    private async ValueTask<McpToolCallResult> DenyByDecisionAsync(
        Activity? activity, McpToolDefinition tool, McpSessionContext sessionContext, TableIdentifier table, TableAccessDecision policyDecision, string deniedCode, CancellationToken cancellationToken)
    {
        activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
        McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
        var reasonCodes = ReasonCodesOf(policyDecision);
        _logger.LogWarning("Decision point denied AI Agent '{Principal}' tool call '{ToolName}' (target: '{TargetTable}') in tenant '{TenantId}'. Reasons: {Reasons}",
            sessionContext.ServicePrincipalId, tool.Name, table, sessionContext.TenantId, reasonCodes);
        await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", $"Access denied by access policy: {reasonCodes}", false, false, 0, cancellationToken).ConfigureAwait(false);

        if (_eventBus != null)
        {
            await _eventBus.PublishAsync(new PolicyDeniedEvent(
                EventId: Guid.NewGuid().ToString("N"), SubjectSid: CallerSidOf(sessionContext), Action: tool.Name,
                Resource: table.ToString(), Reason: PolicyDeniedEvent.DefaultReasonCode,
                Timestamp: DateTimeOffset.UtcNow, TenantId: sessionContext.TenantId,
                ReasonCode: PolicyDeniedEvent.DefaultReasonCode), cancellationToken).ConfigureAwait(false);
        }

        return McpToolError.Fail(deniedCode);
    }

    public async ValueTask<McpToolCallResult> ReadResourceWithGuardrailAsync(
        string resourceUri,
        IReadOnlyList<TableIdentifier> targetTables,
        Func<CancellationToken, Task<string>> readContent,
        McpSessionContext sessionContext,
        bool applyTokenBudget = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceUri);
        ArgumentNullException.ThrowIfNull(targetTables);
        ArgumentNullException.ThrowIfNull(readContent);
        ArgumentNullException.ThrowIfNull(sessionContext);

        var name = ResourceAuditName(resourceUri);
        var notFound = new McpToolCallResult(IsSuccess: false, ContentJson: "{}", ErrorMessage: "Resource not found.");

        using var activity = McpDiagnostics.ActivitySource.StartActivity($"gen_ai.resource {resourceUri}", ActivityKind.Internal);
        activity?.SetTag(McpDiagnostics.GenAiSystemKey, "autheris_mcp");
        activity?.SetTag(McpDiagnostics.GenAiOperationNameKey, "resource_read");
        activity?.SetTag(McpDiagnostics.GenAiToolCallIdKey, sessionContext.SessionId);
        activity?.SetTag(McpDiagnostics.GenAiClientIdKey, sessionContext.ServicePrincipalId);

        // Fail closed: a read without a target is never treated as unrestricted.
        if (targetTables.Count == 0)
        {
            activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
            await RecordAuditEventAsync(name, sessionContext, "DENY", "Unresolvable target table for resource read (fail-closed).", false, false, 0, cancellationToken).ConfigureAwait(false);
            return notFound;
        }

        // Same decision as the equivalent tool call, on every table the resource discloses.
        if (!_options.Value.IsMcpAuthBypassed)
        {
            foreach (var table in targetTables)
            {
                if (McpResourceProvider.IsCatalogLevelResource(resourceUri) ||
                    (table.Equals(McpSemanticTools.SemanticCatalogTable) && !resourceUri.StartsWith("autheris://catalog/datasets/", StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                var decision = await DecideReadAsync(sessionContext, table, cancellationToken).ConfigureAwait(false);
                if (!decision.IsAllowed)
                {
                    activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                    _logger.LogWarning("Decision point denied AI Agent '{Principal}' resource read '{Uri}' (target: '{TargetTable}') in tenant '{TenantId}'.",
                        sessionContext.ServicePrincipalId, resourceUri, table, sessionContext.TenantId);
                    await RecordAuditEventAsync(name, sessionContext, "DENY", $"Access denied by access policy: {ReasonCodesOf(decision)}", false, false, 0, cancellationToken).ConfigureAwait(false);

                    if (_eventBus != null)
                    {
                        await _eventBus.PublishAsync(new PolicyDeniedEvent(
                            EventId: Guid.NewGuid().ToString("N"), SubjectSid: CallerSidOf(sessionContext), Action: "resources/read",
                            Resource: table.ToString(), Reason: PolicyDeniedEvent.DefaultReasonCode,
                            Timestamp: DateTimeOffset.UtcNow, TenantId: sessionContext.TenantId,
                            ReasonCode: PolicyDeniedEvent.DefaultReasonCode), cancellationToken).ConfigureAwait(false);
                    }

                    // Denied and unknown resources answer alike (no existence oracle).
                    return notFound;
                }
            }
        }

        string rawText;
        try
        {
            rawText = await readContent(cancellationToken).ConfigureAwait(false);
        }
        catch (McpResourceNotFoundException)
        {
            activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
            await RecordAuditEventAsync(name, sessionContext, "DENY", "Resource not found or not visible to the caller.", false, false, 0, cancellationToken).ConfigureAwait(false);
            return notFound;
        }

        bool shouldMask = !_options.Value.IsMcpUnmaskedAllowed;
        bool wasMasked = false;
        string text = shouldMask ? ScrubPiiAndSensitiveData(rawText ?? string.Empty, out wasMasked) : rawText ?? string.Empty;
        if (!shouldMask)
        {
            _logger.LogWarning("SECURITY ALERT [WARN]: AI resource read '{Uri}' is running unmasked (warn_allow_unmasked_ai_access is ACTIVE).", resourceUri);
        }

        text = await InspectOutputAsync(name, text, sessionContext, cancellationToken, m => wasMasked |= m).ConfigureAwait(false);

        int estimatedTokens = Math.Max(1, text.Length / 4);
        bool truncated = false;
        int maxTokens = _options.Value.Mcp.MaxTokensPerCall > 0 ? _options.Value.Mcp.MaxTokensPerCall : 4096;
        if (applyTokenBudget && estimatedTokens > maxTokens && text.Length > maxTokens * 4)
        {
            _logger.LogWarning("Resource '{Uri}' ({EstimatedTokens} tokens) exceeded max token budget ({MaxTokens}). Truncating result.", resourceUri, estimatedTokens, maxTokens);
            const string marker = "\n\n[TRUNCATED DUE TO MCP TOKEN BUDGET] Use the search and schema tools to narrow the result.";
            text = string.Concat(text.AsSpan(0, Math.Max(0, (maxTokens * 4) - marker.Length)), marker.AsSpan());
            estimatedTokens = Math.Max(1, text.Length / 4);
            truncated = true;
        }

        await RecordAuditEventAsync(name, sessionContext, "ALLOW", "Resource read under AI guardrails.", wasMasked, truncated, estimatedTokens, cancellationToken).ConfigureAwait(false);

        var verdict = wasMasked ? "masked" : "allow";
        activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, verdict);
        activity?.SetTag(McpDiagnostics.GenAiGuardrailPiiDetectedKey, wasMasked);
        activity?.SetTag(McpDiagnostics.GenAiUsageOutputTokensKey, estimatedTokens);

        return new McpToolCallResult(IsSuccess: true, ContentJson: text, EstimatedTokens: estimatedTokens, IsMasked: wasMasked, TruncatedDueToBudget: truncated);
    }
}
