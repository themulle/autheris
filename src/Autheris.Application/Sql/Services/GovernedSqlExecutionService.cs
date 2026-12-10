namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Pipeline;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Options;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;

/// <summary>
/// AR-05: Coordinates governed SQL rewrite and database execution.
/// Delegating pipeline stages to <see cref="GovernedSqlRewriter"/> and execution to <see cref="GovernedSqlExecutor"/>,
/// and routing cross-source/heterogeneous queries to <see cref="IFederatedQueryExecutionService"/>.
/// </summary>
public sealed partial class GovernedSqlExecutionService : IGovernedSqlExecutionService, ISqlRewritePipeline
{
    internal const string InternalParameterPrefix = "__gql_";
    internal const string ClientParameterPlaceholderPrefix = "__param_";

    /// <summary>
    /// Issue #280: prefix of the executor-side alias of a gateway parameter. It matches no reserved prefix of the text guard
    /// (<c>__gql_</c>, <c>__rls_ks</c>) or of the client name guard, so the rewriter accepts the normalized text.
    /// </summary>
    internal const string GatewayParameterAliasPrefix = "gw_tf_";

    private const int MaxGatewayParameterDigits = 6;

    private readonly IOptions<GatewayOptions> _gatewayOptions;
    private readonly GovernedSqlRewriter _rewriter;
    private readonly GovernedSqlExecutor _executor;
    private readonly Lazy<IFederatedQueryExecutionService>? _federatedExecution;
    private readonly Lazy<Autheris.Application.Analytics.Semantic.ISemanticWebSqlExecutionService>? _semanticWebSql;
    private readonly Lazy<Autheris.Application.Sql.Functions.IWebSqlFunctionReferenceService>? _functionReference;

    public IReadOnlyList<SqlRewriteStageOrder> StageOrder => _rewriter.StageOrder;

    public GovernedSqlExecutionService(
        IOptions<GatewayOptions> options,
        IAuditWriter auditWriter,
        IProviderExecutionGuard executionGuard,
        GovernedSqlRewriteDependencies rewrite,
        GovernedSqlExecutionDependencies execution,
        Lazy<IFederatedQueryExecutionService>? federatedExecution = null,
        ILogger<GovernedSqlExecutionService>? logger = null,
        Lazy<Autheris.Application.Analytics.Semantic.ISemanticWebSqlExecutionService>? semanticWebSql = null)
    {
        ArgumentNullException.ThrowIfNull(executionGuard);
        ArgumentNullException.ThrowIfNull(rewrite);
        ArgumentNullException.ThrowIfNull(execution);
        _federatedExecution = federatedExecution;
        _semanticWebSql = semanticWebSql;
        _functionReference = execution.FunctionReference;
        _gatewayOptions = options ?? throw new ArgumentNullException(nameof(options));

        _rewriter = new GovernedSqlRewriter(
            options,
            rewrite.ConsentResolution,
            rewrite.TableRepository,
            rewrite.ClientIpResolver,
            logger,
            rewrite.ConsentRepository,
            rewrite.SqlEngine,
            rewrite.PolicyFactory,
            rewrite.SqlSecurityValidator,
            rewrite.ConsentCache,
            rewrite.MandatoryFilters,
            rewrite.ContractManager,
            rewrite.AccessProfileRepository,
            rewrite.MemoryCache,
            typedPolicies: rewrite.TypedPolicies,
            timeZoneState: rewrite.TimeZoneState,
            accessDecisionPoint: rewrite.AccessDecisionPoint,
            analyticsOptions: rewrite.AnalyticsOptions,
            protectionProvider: rewrite.ProtectionProvider,
            servicePresence: rewrite.ServicePresence,
            hitlStepUpEnforcer: rewrite.HitLStepUpEnforcer,
            analysisCache: rewrite.AnalysisCache,
            liveEnablement: rewrite.LiveEnablement);

        _executor = new GovernedSqlExecutor(
            _rewriter,
            options,
            auditWriter ?? throw new ArgumentNullException(nameof(auditWriter)),
            executionGuard,
            execution.ConnectionFactory,
            execution.Environment,
            logger,
            execution.ConcurrencyGate,
            execution.SessionInitializer,
            execution.SecretProvider,
            execution.AuditDigester,
            execution.TransportGate,
            execution.CostQuota,
            execution.PageTokenCodec,
            execution.WriteBudgetStore,
            execution.ScopeGuard,
            rewrite.ClientIpResolver,
            execution.ResultCache,
            execution.LiveEnablement);
    }

    /// <summary>Fail-closed: a cross-source query without a federated executor is rejected, never executed locally.</summary>
    private IFederatedQueryExecutionService ResolveFederatedService() =>
        _federatedExecution?.Value
        ?? throw new WebSqlPolicyException("Cross-source query execution service is not configured.");

    public async Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        if (Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.IsSemanticQuery(rawSql) &&
            _semanticWebSql?.Value is { } semantic)
        {
            await semantic.ValidateAsync(rawSql, user, tenantId, ct).ConfigureAwait(false);
            return;
        }

        try
        {
            await _rewriter.ValidateAsync(rawSql, user, tenantId, ct).ConfigureAwait(false);
        }
        catch (CrossSourceRoutingException)
        {
            var federatedService = ResolveFederatedService();
            await federatedService.ValidateAsync(
                rawSql,
                user,
                tenantId,
                dataSourceName: null,
                parameters: null,
                transport: SqlTransports.WebSql,
                readOnlyRequired: false,
                ct).ConfigureAwait(false);
        }
    }

    public async Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        string? dataSourceName,
        CancellationToken ct = default)
    {
        if (Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.IsSemanticQuery(rawSql) &&
            _semanticWebSql?.Value is { } semantic)
        {
            await semantic.ValidateAsync(rawSql, user, tenantId, ct).ConfigureAwait(false);
            return;
        }

        try
        {
            await _rewriter.ValidateAsync(rawSql, user, tenantId, dataSourceName, SqlTransports.WebSql, ct).ConfigureAwait(false);
        }
        catch (CrossSourceRoutingException)
        {
            var federatedService = ResolveFederatedService();
            await federatedService.ValidateAsync(
                rawSql,
                user,
                tenantId,
                dataSourceName,
                parameters: null,
                transport: SqlTransports.WebSql,
                readOnlyRequired: false,
                ct).ConfigureAwait(false);
        }
    }

    public async Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        string? dataSourceName,
        IReadOnlyDictionary<string, object?>? parameters,
        string? transport = SqlTransports.WebSql,
        bool readOnlyRequired = false,
        CancellationToken ct = default)
    {
        if (Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.IsSemanticQuery(rawSql) &&
            _semanticWebSql?.Value is { } semantic)
        {
            await semantic.ValidateAsync(rawSql, user, tenantId, ct).ConfigureAwait(false);
            return;
        }

        var request = new GovernedSqlQueryRequest(
            rawSql,
            Parameters: parameters,
            DataSourceName: dataSourceName,
            Transport: transport,
            ReadOnlyRequired: readOnlyRequired);

        try
        {
            await _executor.ValidateAsync(request, user, tenantId, ct).ConfigureAwait(false);
        }
        catch (CrossSourceRoutingException)
        {
            var federatedService = ResolveFederatedService();
            await federatedService.ValidateAsync(
                rawSql,
                user,
                tenantId,
                dataSourceName,
                parameters,
                transport,
                readOnlyRequired,
                ct).ConfigureAwait(false);
        }
    }

    public async Task<IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>> ValidateWithHintsAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        string? dataSourceName,
        bool readOnlyRequired = false,
        CancellationToken ct = default)
    {
        if (Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.IsSemanticQuery(rawSql) &&
            _semanticWebSql?.Value is { } semantic)
        {
            await semantic.ValidateAsync(rawSql, user, tenantId, ct).ConfigureAwait(false);
            return Array.Empty<Autheris.Domain.Model.WebSqlIndexHint>();
        }

        try
        {
            return await _rewriter.ValidateWithHintsAsync(
                rawSql,
                user,
                tenantId,
                dataSourceName,
                SqlTransports.WebSql,
                readOnlyRequired,
                ct).ConfigureAwait(false);
        }
        catch (CrossSourceRoutingException)
        {
            var federatedService = ResolveFederatedService();
            await federatedService.ValidateAsync(
                rawSql,
                user,
                tenantId,
                dataSourceName,
                parameters: null,
                transport: SqlTransports.WebSql,
                readOnlyRequired: readOnlyRequired,
                ct).ConfigureAwait(false);
            return Array.Empty<Autheris.Domain.Model.WebSqlIndexHint>();
        }
    }

    internal Task<TrinoSqlEngine.Ast.Emit.CompiledSql> CompileAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
        _rewriter.CompileAsync(rawSql, user, tenantId, ct);

    public async Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct = default)
    {
        if (IsShowFunctionsRequest(request))
        {
            await StreamShowFunctionsAsync(request, user, tenantId, rowWriter, ct).ConfigureAwait(false);
            return;
        }

        if (Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.IsSemanticQuery(request.Sql) &&
            _semanticWebSql?.Value is { } semantic)
        {
            await semantic.ExecuteGovernedQueryAsync(request, user, tenantId, rowWriter, ct).ConfigureAwait(false);
            return;
        }

        try
        {
            await _executor.ExecuteGovernedQueryAsync(request, user, tenantId, rowWriter, ct).ConfigureAwait(false);
        }
        catch (CrossSourceRoutingException)
        {
            var federatedService = ResolveFederatedService();
            await federatedService.ExecuteGovernedQueryAsync(request, user, tenantId, rowWriter, ct).ConfigureAwait(false);
        }
    }

    public Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        Func<DbDataReader, CancellationToken, Task> rowWriter,
        CancellationToken ct = default) =>
        ExecuteGovernedQueryAsync(request, user, tenantId, (reader, _, token) => rowWriter(reader, token), ct);

    public async Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        if (IsShowFunctionsRequest(request))
        {
            return await ShowFunctionsBufferedAsync(request, user, tenantId, ct).ConfigureAwait(false);
        }

        if (Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.IsSemanticQuery(request.Sql) &&
            _semanticWebSql?.Value is { } semantic)
        {
            return await semantic.ExecuteQueryBufferedAsync(request, user, tenantId, ct).ConfigureAwait(false);
        }

        try
        {
            return await _executor.ExecuteQueryBufferedAsync(request, user, tenantId, ct).ConfigureAwait(false);
        }
        catch (CrossSourceRoutingException)
        {
            var federatedService = ResolveFederatedService();
            return await federatedService.ExecuteQueryBufferedAsync(request, user, tenantId, ct).ConfigureAwait(false);
        }
    }

    public IAsyncEnumerable<IReadOnlyDictionary<string, object?>> StreamRowsAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return GovernedSqlExecutor.StreamRowsWithExecutorAsync(
            (writer, token) => ExecuteGovernedQueryAsync(request, user, tenantId, writer, token),
            ct);
    }

    // -------------------------------------------------------------
    // Backward-Compatible Static Helper Methods
    // -------------------------------------------------------------

    internal static bool IsDataSourceAllowedForTenant(WebSqlOptions webSqlOptions, TenantId tenantId, string dataSourceName) =>
        IsDataSourceAllowedForTenant(webSqlOptions, tenantId, dataSourceName, logger: null);

    internal static bool IsDataSourceAllowedForTenant(WebSqlOptions webSqlOptions, TenantId tenantId, string dataSourceName, ILogger? logger)
    {
        var tenantAllowlist = webSqlOptions.TenantDataSourceAllowlist;
        if (tenantAllowlist == null || tenantAllowlist.Count == 0)
        {
            return true;
        }

        if (!Enum.IsDefined(webSqlOptions.TenantDataSourceAllowlistMode))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(tenantId.Value))
        {
            if (webSqlOptions.TenantDataSourceAllowlistMode == TenantDataSourceAllowlistMode.AllowGlobalForUnlisted)
            {
                logger?.LogWarning(
                    "WebSQL TenantDataSourceAllowlist is configured ({ConfiguredTenantCount} entries) with AllowGlobalForUnlisted, and the request tenant id is empty; allowing globally permitted data source {DataSource}.",
                    tenantAllowlist.Count,
                    dataSourceName);
                return true;
            }

            return false;
        }

        bool matchedTenant = false;
        bool hasWildcard = false;
        List<string>? wildcardEntry = null;
        foreach (var entry in tenantAllowlist)
        {
            if (string.Equals(entry.Key, "*", StringComparison.Ordinal))
            {
                hasWildcard = true;
                wildcardEntry = entry.Value;
                continue;
            }

            if (!string.Equals(entry.Key, tenantId.Value, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            matchedTenant = true;
            if (!ContainsDataSourceName(entry.Value, dataSourceName))
            {
                return false;
            }
        }

        if (matchedTenant)
        {
            return true;
        }

        if (hasWildcard)
        {
            return ContainsDataSourceName(wildcardEntry, dataSourceName);
        }

        if (webSqlOptions.TenantDataSourceAllowlistMode == TenantDataSourceAllowlistMode.AllowGlobalForUnlisted)
        {
            logger?.LogWarning(
                "WebSQL TenantDataSourceAllowlist is configured ({ConfiguredTenantCount} entries) with AllowGlobalForUnlisted, and tenant {TenantId} is unlisted; allowing globally permitted data source {DataSource}.",
                tenantAllowlist.Count,
                tenantId.Value,
                dataSourceName);
            return true;
        }

        return false;
    }

    private static bool ContainsDataSourceName(List<string>? candidates, string dataSourceName)
    {
        if (candidates == null)
        {
            return false;
        }

        foreach (var candidate in candidates)
        {
            if (string.Equals(candidate, dataSourceName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsDataSourceQueryable(GatewayOptions options, TenantId tenantId, string dataSourceName)
    {
        ArgumentNullException.ThrowIfNull(options);
        var webSqlOptions = options.WebSql;
        return webSqlOptions.Enabled &&
               !string.IsNullOrWhiteSpace(dataSourceName) &&
               SqlDataSourceResolver.TryResolveGloballyAllowedDataSource(options, dataSourceName, out var resolved) &&
               IsDataSourceAllowedForTenant(webSqlOptions, tenantId, resolved);
    }

    internal static bool TryMapProviderToDialect(string? provider, out DatabaseDialect dialect) =>
        DataSourceProvider.TryResolveDialect(provider, out dialect) && SqlDialectMapper.IsExecutable(dialect);

    internal static bool ReferencesColumn(string? tableOrAlias, string referencedColumn, string columnName, TableAccessTarget target) =>
        SqlDataSourceResolver.ReferencesColumn(tableOrAlias, referencedColumn, columnName, target);

    internal static void EnforceMaskedColumnGuardrails(
        TableAccessTarget target,
        TableMetadata tableMeta,
        TableAccessDecision decision,
        SqlQueryMetadata metadata)
    {
        foreach (var col in tableMeta.Columns)
        {
            var lvl = decision.GetEffectiveColumnAccess(col.ColumnName, tableMeta);
            bool isEffectiveHmac = false;
            if (lvl == ColumnAccessLevel.Mask &&
                decision.GetColumnAccess(col.ColumnName) != ColumnAccessLevel.RowDependent &&
                tableMeta.ColumnMaskingRules != null &&
                tableMeta.ColumnMaskingRules.TryGetValue(col.ColumnName, out var rule))
            {
                if (string.Equals(rule.RuleType, "HMAC", StringComparison.OrdinalIgnoreCase))
                {
                    isEffectiveHmac = true;
                }
            }

            if (lvl != ColumnAccessLevel.Clear && !isEffectiveHmac)
            {
                bool isUsedInJoin = false;
                if (metadata.JoinColumnReferences != null && metadata.JoinColumnReferences.Count > 0)
                {
                    isUsedInJoin = metadata.JoinColumnReferences.Any(jc => ReferencesColumn(jc.TableOrAlias, jc.ColumnName, col.ColumnName, target));
                }

                if (isUsedInJoin)
                {
                    string ruleDesc = tableMeta.ColumnMaskingRules != null && tableMeta.ColumnMaskingRules.TryGetValue(col.ColumnName, out var mRule)
                        ? mRule.RuleType ?? "REDACT"
                        : (lvl == ColumnAccessLevel.Deny ? "DENY" : "ABAC_MASK");

                    throw ColumnPolicyViolation(lvl,
                        $"Security Policy Violation: Column '{col.ColumnName}' in table '{target.FullName}' is protected by static redaction ('{ruleDesc}') and cannot be used in a relational JOIN predicate. Joining on static constants produces false Cartesian cross-products and enables side-channel join inference attacks. Configure deterministic HMAC pseudonymization (RuleType = 'HMAC') or join on surrogate foreign keys (e.g. ID).");
                }

                // #322: a window PARTITION BY / ORDER BY over a masked column answers with the window code before execution.
                // A denied column in a window stays a filter-style denial (the existing hidden-column answer).
                bool isUsedInWindow = metadata.WindowColumnReferences is { Count: > 0 } windowRefs &&
                    windowRefs.Any(wc => ReferencesColumn(wc.TableOrAlias, wc.ColumnName, col.ColumnName, target));
                if (isUsedInWindow && lvl == ColumnAccessLevel.Mask)
                {
                    throw new MaskedAggregationException();
                }

                bool isUsedInFilter = false;
                if (metadata.FilterColumnReferences != null && metadata.FilterColumnReferences.Count > 0)
                {
                    isUsedInFilter = metadata.FilterColumnReferences.Any(fc => ReferencesColumn(fc.TableOrAlias, fc.ColumnName, col.ColumnName, target));
                }

                isUsedInFilter |= isUsedInWindow;
                if (isUsedInFilter)
                {
                    string ruleDesc = tableMeta.ColumnMaskingRules != null && tableMeta.ColumnMaskingRules.TryGetValue(col.ColumnName, out var mRule)
                        ? mRule.RuleType ?? "REDACT"
                        : (lvl == ColumnAccessLevel.Deny ? "DENY" : "ABAC_MASK");

                    throw ColumnPolicyViolation(lvl,
                        $"Security Policy Violation: Column '{col.ColumnName}' in table '{target.FullName}' is protected by static redaction or access policy ('{ruleDesc}') and cannot be used in a filter predicate (WHERE/HAVING/ORDER BY). Filtering or sorting on masked or denied columns would run against the redacted value and is forbidden to prevent oracle inference attacks.");
                }
            }
        }
    }

    // a denied (hidden) column answers like a column that does not exist (SQL_POLICY_DENIED); a masked column uses the masked-predicate code.
    private static WebSqlPolicyException ColumnPolicyViolation(ColumnAccessLevel level, string message) =>
        level == ColumnAccessLevel.Deny
            ? new WebSqlTableDeniedException(message)
            : new WebSqlPolicyException(message, TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FilterOnMaskedColumn);

    internal static bool MatchesPostgreSqlCatalogName(TableAccessTarget target, TableIdentifier catalogTable)
    {
        var physicalTable = target.TableNameQuoted ? target.TableName : target.TableName.ToLowerInvariant();
        if (!string.Equals(physicalTable, catalogTable.TableName, StringComparison.Ordinal))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(target.Schema))
        {
            var physicalSchema = target.SchemaQuoted ? target.Schema : target.Schema.ToLowerInvariant();
            if (!string.Equals(physicalSchema, catalogTable.Schema, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// the only gateway-generated names a planned table read may carry that sit under a reserved prefix: the pushed-predicate
    /// markers of <c>PushedClauseBuilder</c> (<c>p_pd_&lt;n&gt;</c>, list items <c>p_pd_&lt;n&gt;_&lt;i&gt;</c>), anchored, not the bare prefix.
    /// </summary>
    private static readonly Regex PushedPredicateParameterName =
        new("^p_pd_[0-9]{1,4}(_[0-9]{1,4})?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

    /// <param name="parameters">The request parameters.</param>
    /// <param name="plannedTableRead">
    /// pass<c>request.PlannedTableRead</c> and nothing else (never client input). Admits only the anchored pushed-predicate
    /// pattern; every other reserved prefix stays rejected. Default strict.
    /// </param>
    internal static void EnsureClientParameterNames(IReadOnlyDictionary<string, object?>? parameters, bool plannedTableRead = false)
    {
        if (parameters == null || parameters.Count == 0) return;

        foreach (var paramName in parameters.Keys)
        {
            var trimmed = paramName.TrimStart('@');
            if (plannedTableRead && PushedPredicateParameterName.IsMatch(trimmed))
            {
                continue;
            }

            if (trimmed.StartsWith(InternalParameterPrefix, StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("p_rls_", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("rls_", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith(ClientParameterPlaceholderPrefix, StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("p_pd_", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith(GatewayParameterAliasPrefix, StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("__rls_ks", StringComparison.OrdinalIgnoreCase))
            {
                throw new WebSqlPolicyException("A request parameter uses a reserved gateway parameter name.");
            }
        }
    }

    /// <summary>
    /// Issue #280: the client parameters plus the gateway-generated parameters of a planned read, for name normalization only.
    /// Fail-closed: a gateway map on a non-planned read, a collision, a list value, a reserved or non-<c>__gql_tf_</c> name, or too many
    /// parameters throws. Messages never carry a name or a value.
    /// </summary>
    internal static IReadOnlyDictionary<string, object?>? MergeGatewayParameters(GovernedSqlQueryRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var gateway = request.GatewayParameters;
        if (gateway == null || gateway.Count == 0)
        {
            return request.Parameters;
        }

        if (!request.PlannedTableRead && !request.StructuredViewRead)
        {
            throw new System.Security.SecurityException("Gateway parameters require a planned table read or a structured view (fail-closed).");
        }

        if (gateway.Count > Autheris.Application.Sql.Tree.TreeSqlCompiler.MaxParameters)
        {
            throw new System.Security.SecurityException("Too many gateway parameters (fail-closed).");
        }

        var tfPrefix = Autheris.Application.Sql.Tree.TreeFilterClauseBuilder.ParameterPrefix.TrimStart('@');
        var merged = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (request.Parameters != null)
        {
            foreach (var (name, value) in request.Parameters)
            {
                if (!merged.TryAdd(name.TrimStart('@'), value))
                {
                    throw new System.Security.SecurityException("A statement parameter name is bound twice (fail-closed).");
                }
            }
        }

        foreach (var (name, value) in gateway)
        {
            var trimmed = name.TrimStart('@');
            if (string.IsNullOrEmpty(trimmed) ||
                !trimmed.StartsWith(tfPrefix, StringComparison.OrdinalIgnoreCase) ||
                Autheris.Application.Identity.Attributes.CallerAttributeParameterName.IsReserved(trimmed) ||
                Autheris.Application.Sql.ListParameters.ListParameterNormalizer.IsListCandidate(value) ||
                !IsGatewayScalar(value))
            {
                throw new InvalidOperationException("A gateway parameter is not a scalar planned-read parameter.");
            }

            // The merged map is keyed by the alias (never by the reserved gateway name). A client entry under the original name or the
            // alias, or two gateway names with the same alias, fails closed (OrdinalIgnoreCase everywhere).
            var alias = GatewayParameterAlias(trimmed);
            if (merged.ContainsKey(trimmed) || !merged.TryAdd(alias, value))
            {
                throw new System.Security.SecurityException("A statement parameter name is bound twice (fail-closed).");
            }
        }

        return merged;
    }

    /// <summary>
    /// The alias of a validated gateway parameter name (<c>@__gql_tf_N</c> to <c>gw_tf_N</c>). Throws for any other name, so no
    /// gateway name reaches the rewriter unaliased. The message carries no name.
    /// </summary>
    internal static string GatewayParameterAlias(string name)
    {
        var tfPrefix = Autheris.Application.Sql.Tree.TreeFilterClauseBuilder.ParameterPrefix.TrimStart('@');
        var trimmed = name.TrimStart('@');
        if (!trimmed.StartsWith(tfPrefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("A gateway parameter is not a scalar planned-read parameter.");
        }

        var suffix = trimmed[tfPrefix.Length..];
        if (suffix.Length is 0 or > MaxGatewayParameterDigits)
        {
            throw new InvalidOperationException("A gateway parameter is not a scalar planned-read parameter.");
        }

        foreach (var c in suffix)
        {
            if (!char.IsAsciiDigit(c))
            {
                throw new InvalidOperationException("A gateway parameter is not a scalar planned-read parameter.");
            }
        }

        return GatewayParameterAliasPrefix + suffix;
    }

    /// <summary>
    /// Inverse of <see cref="GatewayParameterAlias"/>: resolves an internal alias (<c>gw_tf_N</c>) back to its unaliased
    /// gateway parameter name (<c>__gql_tf_N</c>) so keyset capture can read values from <see cref="GovernedSqlQueryRequest.TokenBoundParameters"/>.
    /// </summary>
    internal static bool TryGetGatewaySourceParameterName(string alias, out string sourceName)
    {
        sourceName = string.Empty;
        if (!alias.StartsWith(GatewayParameterAliasPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var suffix = alias.AsSpan(GatewayParameterAliasPrefix.Length);
        if (suffix.Length is 0 or > MaxGatewayParameterDigits)
        {
            return false;
        }

        foreach (var c in suffix)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        var tfPrefix = Autheris.Application.Sql.Tree.TreeFilterClauseBuilder.ParameterPrefix.AsSpan(1);
        sourceName = string.Concat(tfPrefix, suffix);
        return true;
    }

    /// <summary>
    /// The aliases of the validated gateway parameters of a planned read: the only parameters that may be a SQL Server LIKE pattern
    /// (<c>CompileRequest.GatewayLikePatternParameters</c>). Empty without a gateway map; throws for an invalid name like the alias itself.
    /// </summary>
    internal static IReadOnlySet<string> GatewayParameterAliases(IReadOnlyDictionary<string, object?>? gatewayParameters) =>
        gatewayParameters is not { Count: > 0 }
            ? FrozenSet<string>.Empty
            : gatewayParameters.Keys.Select(GatewayParameterAlias).ToFrozenSet(StringComparer.Ordinal);

    internal static bool IsGatewayScalar(object? value) =>
        value is null or string or decimal or Guid or DateTime or DateTimeOffset or DateOnly or TimeOnly or TimeSpan ||
        (value.GetType() is { IsPrimitive: true } or { IsEnum: true });

    internal static string NormalizeClientParameters(
        string sql,
        IReadOnlyDictionary<string, object?>? parameters,
        out IReadOnlyCollection<string> replacedNames) =>
        NormalizeClientParameters(sql, parameters, null, out replacedNames);

    /// <summary>
    /// Issue #280: with <paramref name="gatewayParameters"/> (planned read, validated by <see cref="MergeGatewayParameters"/>), a text
    /// placeholder of a gateway name is replaced by the placeholder of its alias; <paramref name="parameters"/> then holds the merged
    /// map, whose alias keys are never matched against the text (a text <c>@gw_tf_0</c> stays unbound).
    /// </summary>
    internal static string NormalizeClientParameters(
        string sql,
        IReadOnlyDictionary<string, object?>? parameters,
        IReadOnlyDictionary<string, object?>? gatewayParameters,
        out IReadOnlyCollection<string> replacedNames)
    {
        if (sql.Contains(ClientParameterPlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new WebSqlPolicyException("The SQL statement uses a reserved identifier prefix.");
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        replacedNames = names;
        bool hasGateway = gatewayParameters is { Count: > 0 };
        if ((!hasGateway && (parameters == null || parameters.Count == 0)) || sql.IndexOf('@', StringComparison.Ordinal) < 0)
        {
            return sql;
        }

        var gatewayNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var aliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (hasGateway)
        {
            foreach (var gatewayName in gatewayParameters!.Keys)
            {
                var trimmedGateway = gatewayName.TrimStart('@');
                gatewayNames.Add(trimmedGateway);
                aliases.Add(GatewayParameterAlias(trimmedGateway));
            }
        }

        var supplied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (parameters != null)
        {
            foreach (var key in parameters.Keys)
            {
                var trimmedKey = key.TrimStart('@');
                if (!aliases.Contains(trimmedKey))
                {
                    supplied.Add(trimmedKey);
                }
            }
        }

        return SqlPlaceholderScanner.Replace(sql, name =>
        {
            if (gatewayNames.Contains(name))
            {
                var alias = GatewayParameterAlias(name);
                names.Add(alias);
                return ClientParameterPlaceholderPrefix + alias;
            }

            if (supplied.Contains(name))
            {
                names.Add(name);
                return ClientParameterPlaceholderPrefix + name;
            }

            return null;
        });
    }
}
