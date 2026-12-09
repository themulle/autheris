namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Diagnostics;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Cost;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Sql.ListParameters;
using Autheris.Application.Sql.Paging;
using Autheris.Application.Sql.Synthetic;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// AR-05: Dedicated execution engine for governed WebSQL queries and DML statements.
/// Handles connection management, session initialization, concurrency gating, audit recording, and result buffering.
/// X1.2: the only text that reaches a command is <see cref="CompiledSql.Sql"/>, bound through <see cref="CompiledSqlBinders"/>;
/// governed DML runs through the checked executor inside the session transaction; provider errors are reduced to stable codes.
/// </summary>
public sealed partial class GovernedSqlExecutor
{
    private const string InternalParameterPrefix = GovernedSqlExecutionService.InternalParameterPrefix;
    // 07(e): the parameters of a substituted row-filter key-set subquery; user SQL and request parameters cannot use the prefix.
    private const string KeySetParameterPrefix = "__rls_ks";
    private const int ThrottledRetryAfterSeconds = 2;

    private readonly GovernedSqlRewriter _rewriter;
    private readonly IOptions<GatewayOptions> _options;
    private readonly IAuditWriter _auditWriter;
    private readonly ISqlConnectionFactory? _connectionFactory;
    private readonly IHostEnvironment? _environment;
    private readonly ILogger? _logger;
    private readonly ITableReadConcurrencyGate? _concurrencyGate;
    private readonly IDbSessionContextInitializer _sessionInitializer;
    private readonly SqlDataSourceResolver _dataSourceResolver;
    private readonly CompiledSqlAuditDigester _digester;
    private readonly IProviderExecutionGuard _executionGuard;
    private readonly Autheris.Application.DataSources.IDataSourceTransportGate _transportGate;
    private readonly Autheris.Application.Sql.Paging.IWebSqlPageTokenCodec _pageTokenCodec;
    private readonly IKeyVaultSecretProvider? _secrets;
    private readonly Autheris.Application.Common.Quota.IScopeQueryExecutionGuard _scopeGuard;
    private readonly Autheris.Application.Common.Interfaces.IClientIpResolver? _clientIpResolver;

    public GovernedSqlExecutor(
        GovernedSqlRewriter rewriter,
        IOptions<GatewayOptions> options,
        IAuditWriter auditWriter,
        IProviderExecutionGuard executionGuard,
        ISqlConnectionFactory? connectionFactory = null,
        IHostEnvironment? environment = null,
        ILogger? logger = null,
        ITableReadConcurrencyGate? concurrencyGate = null,
        IDbSessionContextInitializer? sessionInitializer = null,
        IKeyVaultSecretProvider? secretProvider = null,
        CompiledSqlAuditDigester? auditDigester = null,
        Autheris.Application.DataSources.IDataSourceTransportGate? transportGate = null,
        Autheris.Application.Common.Quota.IQueryCostQuota? costQuota = null,
        Autheris.Application.Sql.Paging.IWebSqlPageTokenCodec? pageTokenCodec = null,
        Autheris.Application.Policy.WriteGrants.IWriteBudgetStore? writeBudgetStore = null,
        Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? scopeGuard = null,
        Autheris.Application.Common.Interfaces.IClientIpResolver? clientIpResolver = null,
        Autheris.Application.Sql.ResultCache.IWebSqlResultCache? resultCache = null,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? liveEnablement = null)
    {
        _resultCache = resultCache;
        _costQuota = costQuota;
        _writeBudgetStore = writeBudgetStore;
        _scopeGuard = scopeGuard ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;
        _clientIpResolver = clientIpResolver;
        // Issue #447 no gate means deny, never pass-through.
        _transportGate = transportGate ?? Autheris.Application.DataSources.TransportGateFallback.Current;
        _rewriter = rewriter ?? throw new ArgumentNullException(nameof(rewriter));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _auditWriter = auditWriter ?? throw new ArgumentNullException(nameof(auditWriter));
        _connectionFactory = connectionFactory;
        _environment = environment;
        _secrets = secretProvider;
        _logger = logger;
        _concurrencyGate = concurrencyGate;
        _sessionInitializer = sessionInitializer ?? new DbSessionContextInitializer();
        _dataSourceResolver = new SqlDataSourceResolver(_options, logger, liveEnablement);
        // L-A1: the host registers one singleton (one key read); only unit-test construction builds its own.
        _digester = auditDigester ?? new CompiledSqlAuditDigester(_options, secretProvider, environment);
        // L-A3: the guard is a required dependency; there is no silent pass-through fallback in the executor.
        _executionGuard = executionGuard ?? throw new ArgumentNullException(nameof(executionGuard));
        _pageTokenCodec = pageTokenCodec ?? new Autheris.Application.Sql.Paging.WebSqlPageTokenCodec(_digester);
    }

    public async Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct = default)
    {
        await ExecuteCoreAsync(request, user, tenantId, rowWriter, ct).ConfigureAwait(false);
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
        ArgumentNullException.ThrowIfNull(request);

        var rows = new List<IReadOnlyDictionary<string, object?>>();
        var columns = new List<string>();
        IReadOnlyList<SqlResultColumn> columnDescriptions = Array.Empty<SqlResultColumn>();
        var maskedColumns = default(System.Collections.Immutable.ImmutableArray<bool>);
        bool isTruncated = false;
        var sw = Stopwatch.StartNew();

        GovernedSqlPageOutcome? pageOutcome = null;
        if (request.Page != null || request.NextToken != null)
            request = request with { OnPageOutcome = outcome => pageOutcome = outcome };

        IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>? indexHints = null;
        if (request.OnIndexHints == null)
            request = request with { OnIndexHints = hints => indexHints = hints };

        var sourceStats = default(Autheris.Application.Usage.SourceExecutionStats);
        var innerOnSourceStats = request.OnSourceStats;
        request = request with
        {
            OnSourceStats = stats =>
            {
                sourceStats = stats;
                innerOnSourceStats?.Invoke(stats);
            }
        };

        await ExecuteCoreAsync(
            request,
            user,
            tenantId,
            async (reader, info, token) =>
            {
                columnDescriptions = info.Columns;
                maskedColumns = info.MaskedColumns;
                foreach (var column in columnDescriptions)
                {
                    columns.Add(column.Name);
                }

                var budget = request.ResultByteBudget ?? ResultByteBudget.BufferedDefault;
                long totalBytes = 0;
                while (await reader.ReadAsync(token).ConfigureAwait(false))
                {
                    budget.ChargeRowOverhead(reader.FieldCount, ref totalBytes);
                    var row = new Dictionary<string, object?>(reader.FieldCount, StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < reader.FieldCount; i++)
                    {
                        row[columns[i]] = budget.ReadValue(reader, i, ref totalBytes);
                    }
                    rows.Add(row);
                }

                isTruncated = reader is IRowLimitProbe { HasMoreRows: true };
            },
            ct).ConfigureAwait(false);

        sw.Stop();

        if (pageOutcome?.Page != null && rows.Count > pageOutcome.Page.Size)
        {
            rows = rows.Take(pageOutcome.Page.Size).ToList();
            isTruncated = true;
        }

        // A continuation can only start inside the rows this page delivered.
        var mintResume = pageOutcome?.ResumeAfter;
        var deliveredRows = rows.Count;
        Func<int, string?>? resumeAfter = mintResume is null ? null : kept => kept >= deliveredRows ? null : mintResume(kept);

        return new GovernedSqlResult(
            request.Sql, columns.AsReadOnly(), rows.AsReadOnly(), rows.Count, sw.ElapsedMilliseconds,
            isTruncated, columnDescriptions, !_options.Value.IsColumnMaskingDisabled,
            pageOutcome?.Page, pageOutcome?.NextToken, pageOutcome?.PagingUnavailable, indexHints, sourceStats, maskedColumns)
        {
            ResumeAfter = resumeAfter,
        };
    }

    public IAsyncEnumerable<IReadOnlyDictionary<string, object?>> StreamRowsAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return StreamRowsWithExecutorAsync(
            (writer, token) => ExecuteCoreAsync(request, user, tenantId, writer, token),
            ct);
    }

    internal static async IAsyncEnumerable<IReadOnlyDictionary<string, object?>> StreamRowsWithExecutorAsync(
        Func<Func<DbDataReader, GovernedResultInfo, CancellationToken, Task>, CancellationToken, Task> executeAsync,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(executeAsync);

        var channel = System.Threading.Channels.Channel.CreateBounded<IReadOnlyDictionary<string, object?>>(
            new System.Threading.Channels.BoundedChannelOptions(1)
            {
                FullMode = System.Threading.Channels.BoundedChannelFullMode.Wait,
                SingleReader = true,
                SingleWriter = true,
                AllowSynchronousContinuations = false
            });

        using var producerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var producerToken = producerCts.Token;

        var executionTask = Task.Run(async () =>
        {
            try
            {
                await executeAsync(
                    async (reader, _, token) =>
                    {
                        var columnDescriptions = SqlResultColumns.Describe(reader);
                        var columns = new string[columnDescriptions.Count];
                        for (int i = 0; i < columnDescriptions.Count; i++)
                        {
                            columns[i] = columnDescriptions[i].Name;
                        }

                        while (await reader.ReadAsync(token).ConfigureAwait(false))
                        {
                            var row = new Dictionary<string, object?>(reader.FieldCount, StringComparer.OrdinalIgnoreCase);
                            for (int i = 0; i < reader.FieldCount; i++)
                            {
                                row[columns[i]] = reader.IsDBNull(i) ? null : reader.GetValue(i);
                            }

                            await channel.Writer.WriteAsync(row, token).ConfigureAwait(false);
                        }
                    },
                    producerToken).ConfigureAwait(false);

                channel.Writer.TryComplete();
            }
            catch (Exception ex)
            {
                channel.Writer.TryComplete(ex);
                throw;
            }
        }, CancellationToken.None);

        bool completedEnumerating = false;
        try
        {
            await foreach (var row in channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                yield return row;
            }
            completedEnumerating = true;
        }
        finally
        {
            if (!completedEnumerating)
            {
                await producerCts.CancelAsync().ConfigureAwait(false);
            }

            try
            {
                await executionTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!completedEnumerating)
            {
                // Expected when enumeration stops early (consumer break, consumer exception, or caller cancellation).
            }
        }
    }

    private async Task<string> ExecuteCoreAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(rowWriter);

        AuditLogEntry? pendingDenyEntry = null;
        Exception? pendingDenyException = null;
        var executionResult = await _scopeGuard.RunAsync(user, apiKey: null, Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.ResolveClientIp(_clientIpResolver), async (lease, scopedCt) =>
        {
            var effectiveRequest = !request.PlannedTableRead && lease.MaxResultRows is > 0
                ? ClampToLease(request, lease)
                : request;
            var (result, denyEntry, denyException) = await ExecuteCoreScopedAsync(effectiveRequest, user, tenantId, rowWriter, scopedCt).ConfigureAwait(false);
            pendingDenyEntry = denyEntry;
            pendingDenyException = denyException;
            return result ?? string.Empty;
        }, ct).ConfigureAwait(false);

        if (pendingDenyEntry is not null)
        {
            // Keep the non-DML deny audit inside ExecuteCoreAsync so audit architecture ratchets trace to this method.
            await _auditWriter.RecordAsync(pendingDenyEntry, CancellationToken.None).ConfigureAwait(false);
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(pendingDenyException!);
        }

        return executionResult;
    }

    private async Task<(string? Result, AuditLogEntry? DenyEntry, Exception? DenyException)> ExecuteCoreScopedAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(rowWriter);

        var dmlContext = new DmlAuditContext();
        string? requestedDs = null;
        string sqlForRewrite;
        GovernedRewrite rewrite;
        IReadOnlyDictionary<string, object?> clientValues;
        ClientListShapes shapes;
        ClientNullShapes nullShapes;
        try
        {
            requestedDs = !string.IsNullOrWhiteSpace(request.DataSourceName)
                ? _dataSourceResolver.ResolveAllowedDataSource(request.DataSourceName, tenantId)
                : null;

            GovernedSqlExecutionService.EnsureClientParameterNames(request.Parameters, request.PlannedTableRead);

            var bindNames = GovernedSqlExecutionService.MergeGatewayParameters(request);
            sqlForRewrite = GovernedSqlExecutionService.NormalizeClientParameters(request.Sql, bindNames, request.GatewayParameters, out var referencedNames);

            if (request.NextToken != null || request.Page != null)
            {
                // the analysis of Stage 1 below, from the shared analysis cache: same token options and engine, so the rewrite
                // reuses it and cannot accept what this check rejects (or the reverse).
                var meta = await _rewriter.AnalyzeStage1Async(sqlForRewrite, ct).ConfigureAwait(false);
                dmlContext.Analysis = meta;
                if (meta.StatementType != SqlStatementType.Select)
                {
                    throw new SqlPagingUnsupportedException();
                }
            }

            if (request.NextToken != null)
            {
                if (user.GetUserSid() == null)
                {
                    throw new SqlPagingTokenInvalidException();
                }

                string sourceId = requestedDs ?? _options.Value.WebSql.DefaultDataSourceName;
                string transport = request.Transport ?? "WebSql";
                long maxOffset = _options.Value.WebSql.Paging?.MaxOffset ?? 10_000;
                var decoded = _pageTokenCodec.DecodeToken(
                    request.NextToken,
                    request.Sql,
                    request.TokenBoundParameters,
                    user,
                    tenantId,
                    sourceId,
                    transport,
                    maxOffset);

                if (request.Page != null && request.Page.Size != decoded.Size)
                {
                    throw new SqlPagingTokenInvalidException();
                }

                if (_scopeGuard.TryGetAmbient(out var tokenLease) && tokenLease.MaxResultRows is > 0 and var tokenCap && decoded.Size > tokenCap)
                {
                    throw new SqlPagingTokenInvalidException();
                }

                request = request with
                {
                    Page = new SqlPageWindow(decoded.Offset, decoded.Size, decoded.PageNumber),
                    Keyset = decoded.Keyset
                };
            }

            // Scalars, and lists on the transports that may carry them; an object is a 400. The binder reads a client
            // value only by the name the statement uses. A list the statement does not reference is dropped here.
            var referenced = referencedNames as IReadOnlySet<string> ?? new HashSet<string>(referencedNames, StringComparer.OrdinalIgnoreCase);
            clientValues = BuildClientValues(request, referenced);
            shapes = ClientListParameters.Shapes(clientValues, referenced);
            nullShapes = ClientListParameters.NullShapes(clientValues, referenced);
            rewrite = await _rewriter.RewriteCoreAsync(sqlForRewrite, user, tenantId, requestedDs, dmlContext, ct, request.RowLimit, probeExtraRow: true, plannedTableRead: request.PlannedTableRead, gatewayLikePatternParameters: GovernedSqlExecutionService.GatewayParameterAliases(request.GatewayParameters), clientLists: shapes, clientNulls: nullShapes, page: request.Page, readOnlyRequired: request.ReadOnlyRequired, transport: request.Transport,
                keysetSeek: request.Keyset is { } k ? new TrinoSqlEngine.KeysetSeek(k.ShapeHash, k.Values) : null,
                hasNextToken: request.NextToken != null,
                plannedTableDecisions: request.PlannedTableDecisions,
                plannedMinGroupSize: request.PlannedMinGroupSize,
                plannedMetricViewRowReadEquivalent: request.PlannedMetricViewRowReadEquivalent).ConfigureAwait(false);
            if (request.Page != null && rewrite.Compiled.StatementClass != SqlStatementClass.Select)
            {
                throw new SqlPagingUnsupportedException();   // the compiled statement confirms the Stage-1 decision
            }
        }
        catch (Exception policyEx) when (IsAuditedRejection(policyEx, ct))
        {
            if (policyEx is not (SqlPagingTokenInvalidException or Antlr4.Runtime.Misc.ParseCanceledException or Antlr4.Runtime.RecognitionException))
            {
                await ChargeFailureFeeOnDenialAsync(user).ConfigureAwait(false);
            }
            string auditDs = requestedDs ?? _options.Value.WebSql.DefaultDataSourceName;
            // only the gateway's own policy messages are stored; an engine exception is reduced to its stable code.
            // L-4: the same holds for the engine errors that the error mapper owns (unsupported construct, reserved identifier, syntax
            // error, limits): the stable code is stored, never the message, and the exception is rethrown for the error surface to map.
            string reason = DeniedReason(policyEx);
            if (dmlContext.IsDml)
            {
                await RecordDmlAuditAsync(tenantId, user, auditDs, dmlContext, AuditEventTypes.WebSqlDmlRejected, "DENY", compiled: null, affectedRows: null, reason: reason, synthetic: false, originalSql: request.Sql,
                    denial: DmlDenyCodes.Classify(policyEx)).ConfigureAwait(false);
                DmlRejectionAudit.MarkAudited(policyEx);
            }
            else
            {
                var (redactedOriginalSql, originalSqlHash) = _digester.Anonymize(request.Sql);
                var userSid = user.GetUserSid() ?? new Sid("anonymous");
                var deniedDetails = new AuditDetailsBuilder()
                    .WithField("originalSql", redactedOriginalSql)
                    .WithField("originalSqlHash", originalSqlHash)
                    .WithField("dataSource", auditDs)
                    .WithField("reasonCode", policyEx switch
                    {
                        WebSqlPolicyException { Code: GovernedSqlErrorCodes.CompilerInvariant } => GovernedSqlErrorCodes.CompilerInvariant,
                        WebSqlPolicyException => "POLICY_VIOLATION",
                        SecurityException => "SECURITY_VIOLATION",
                        _ => reason
                    })
                    .WithField("error", reason);
                // never parsed again on the deny path: the estimate exists only when Stage 1 of this request produced an analysis
                if (dmlContext.Analysis is { } stage1)
                {
                    deniedDetails.WithField("estimatedCost", CalculateEstimatedCost(request, stage1, page: null));
                }
                if (dmlContext.HasRecursiveCte)
                {
                    deniedDetails.WithField("recursiveCte", true);   // 09
                }

                var detailsJson = deniedDetails.Build();

                return (null, new AuditLogEntry
                {
                    TenantId = tenantId,
                    EventType = AuditEventTypes.WebSqlQueryDenied,
                    ActorSid = userSid,
                    TargetTable = auditDs,
                    Decision = "DENY",
                    TraceId = TraceContextResolver.GetCurrentTraceId(),
                    DetailsJson = detailsJson
                }, policyEx);
            }
            throw;
        }

        request.OnDatasetFacts?.Invoke(rewrite.DatasetFacts ?? []);

        var cachePlan = await PlanResultCacheAsync(request, user, tenantId, rewrite, dmlContext, clientValues, sqlForRewrite, requestedDs, shapes, ct, nullShapes).ConfigureAwait(false);
        var result = await ExecuteRewrittenAsync(request, user, tenantId, rewrite, dmlContext, clientValues, rowWriter, ct, cachePlan).ConfigureAwait(false);
        return (result, null, null);
    }

    internal async Task ValidateAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);

        string? requestedDs = !string.IsNullOrWhiteSpace(request.DataSourceName)
            ? _dataSourceResolver.ResolveAllowedDataSource(request.DataSourceName, tenantId)
            : null;

        GovernedSqlExecutionService.EnsureClientParameterNames(request.Parameters, request.PlannedTableRead);

        var bindNames = GovernedSqlExecutionService.MergeGatewayParameters(request);
        string sqlForRewrite = GovernedSqlExecutionService.NormalizeClientParameters(request.Sql, bindNames, request.GatewayParameters, out var referencedNames);

        var referenced = referencedNames as IReadOnlySet<string> ?? new HashSet<string>(referencedNames, StringComparer.OrdinalIgnoreCase);
        var clientValues = BuildClientValues(request, referenced);
        var shapes = ClientListParameters.Shapes(clientValues, referenced);
        var nullShapes = ClientListParameters.NullShapes(clientValues, referenced);

        await _rewriter.RewriteCoreAsync(
            sqlForRewrite,
            user,
            tenantId,
            requestedDs,
            dmlContext: null,
            ct,
            request.RowLimit,
            probeExtraRow: false,
            plannedTableRead: request.PlannedTableRead,
            gatewayLikePatternParameters: GovernedSqlExecutionService.GatewayParameterAliases(request.GatewayParameters),
            clientLists: shapes,
            clientNulls: nullShapes,
            page: request.Page,
            readOnlyRequired: request.ReadOnlyRequired,
            transport: request.Transport,
            plannedTableDecisions: request.PlannedTableDecisions,
            plannedMinGroupSize: request.PlannedMinGroupSize,
            plannedMetricViewRowReadEquivalent: request.PlannedMetricViewRowReadEquivalent,
            enforceStepUp: false).ConfigureAwait(false);
    }

    internal Task<string> ExecuteRewrittenAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        GovernedRewrite rewrite,
        DmlAuditContext dmlContext,
        IReadOnlyDictionary<string, object?> clientValues,
        Func<DbDataReader, CancellationToken, Task> rowWriter,
        CancellationToken ct) =>
        ExecuteRewrittenAsync(request, user, tenantId, rewrite, dmlContext, clientValues, (reader, _, token) => rowWriter(reader, token), ct);

    /// <summary>
    /// Everything after a successful compile. Separate (and internal) so that the dialect agreement and the fail-closed rules of the
    /// execution half are testable without a rewriter.
    /// </summary>
    internal async Task<string> ExecuteRewrittenAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        GovernedRewrite rewrite,
        DmlAuditContext dmlContext,
        IReadOnlyDictionary<string, object?> clientValues,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct,
        ResultCachePlan? cachePlan = null)
    {
        var compiled = rewrite.Compiled;
        string dsName = rewrite.DataSourceName;

        var admission = request.Admission ?? cachePlan?.Admission;
        var executionSw = Stopwatch.StartNew();
        long deliveredOrAffectedRows = 0;
        bool dmlIntentRecorded = false;
        bool executionFailed = false;
        bool servedFromCache = false;
        ResultCacheFill? cacheFill = null;
        // The page statement (the cache may swap in the full statement below); its keyset shape seeds the next token.
        var pageRewrite = rewrite;

        try
        {
            // Issue #447 C1: the resolved source of the rewrite, before the ALLOW audit record and before any connection exists.
            await _transportGate.EnsureCatalogSourceAsync(dsName, ct).ConfigureAwait(false);

            admission ??= await AdmitCostAsync(request, user, rewrite.Metadata, PagePricingFor(request, rewrite), rewrite.IndexHints, ct).ConfigureAwait(false);

            if (rewrite.IndexHints is { Count: > 0 })
            {
                request.OnIndexHints?.Invoke(rewrite.IndexHints);
            }

            var connOptions = _dataSourceResolver.ResolveConnectionOptions(dsName);

            cacheFill = await LookupResultCacheAsync(cachePlan, dsName, ct).ConfigureAwait(false);
            rewrite = ResultCacheExecutionRewrite(rewrite, cachePlan, cacheFill);
            compiled = rewrite.Compiled;

            if (!dmlContext.IsDml)
            {
                var (redactedOriginalSql, originalSqlHash) = _digester.Anonymize(request.Sql);
                var userSid = user.GetUserSid() ?? new Sid("anonymous");
                var fields = new Dictionary<string, object?>
                {
                    ["originalSql"] = redactedOriginalSql,
                    ["originalSqlHash"] = originalSqlHash,
                    ["dataSource"] = dsName,
                    ["virtual_filters"] = rewrite.VirtualFilters
                };
                if (admission != null)
                {
                    fields["cost"] = new Dictionary<string, object?>
                    {
                        ["estimated"] = admission.ReservedCost,
                        ["maxAllowed"] = admission.MaxAllowedCost,
                        ["tier"] = admission.Policy.Tier.ToString()
                    };
                }
                if (connOptions?.Databricks is { } db)
                {
                    AddDatabricksAuditFields(fields, db, tenantId, _secrets, _environment, _logger);
                }
                AddCallerAttributeAuditFields(fields, rewrite, compiled);
                AddCompiledAuditFields(fields, compiled, clientValues);
                AddResultCacheAuditFields(fields, cachePlan, cacheFill);
                if (rewrite.KeysetPage)
                {
                    fields["keyset"] = true;
                }
                if (rewrite.MaskedColumnsAudit is { Count: > 0 })
                {
                    fields["masked_columns"] = rewrite.MaskedColumnsAudit;
                }
                await _auditWriter.RecordAsync(new AuditLogEntry
                {
                    TenantId = tenantId,
                    EventType = AuditEventTypes.WebSqlQuery,
                    ActorSid = userSid,
                    TargetTable = dsName,
                    Decision = "ALLOW",
                    TraceId = TraceContextResolver.GetCurrentTraceId(),
                    DetailsJson = System.Text.Json.JsonSerializer.Serialize(fields)
                }, ct).ConfigureAwait(false);
            }

        if (await TryServeResultCacheAsync(request, user, tenantId, rewrite, pageRewrite, cachePlan, cacheFill, rowWriter, ct).ConfigureAwait(false))
        {
            servedFromCache = true;
            return compiled.Sql;
        }

        if (connOptions == null || (string.IsNullOrWhiteSpace(connOptions.ConnectionString) && !DataSourceProvider.Is(connOptions.Provider, DatabaseDialect.Databricks)) || _connectionFactory == null)
        {
            bool isDev = _environment != null &&
                         string.Equals(_environment.EnvironmentName, "Development", StringComparison.OrdinalIgnoreCase);
            bool isExplicitlyAllowed = _options.Value.AreExternalSystemsMockedIfUnreachable;

            if (!isDev && !isExplicitlyAllowed)
            {
                throw new GatewayNotImplementedException($"No active database connection configured for data source '{dsName}'. Synthetic fallback is disabled outside Development.");
            }

            if (dmlContext.IsDml)
            {
                await RecordDmlAuditAsync(tenantId, user, dsName, dmlContext, AuditEventTypes.WebSqlDmlExecuted, "ALLOW", compiled, affectedRows: 0, reason: null, synthetic: true).ConfigureAwait(false);
            }

            // G-11: only after a successful Compile, and only the compiled text (markers, never a bound value).
            using var syntheticReader = new SyntheticDataTableReader(compiled.Sql);
            var synCols = SqlResultColumns.Describe(syntheticReader);
            var synMasks = compiled.OutputColumnMasks;
            if (synMasks.IsDefault || synMasks.Length != syntheticReader.FieldCount)
            {
                synMasks = ImmutableArray.CreateRange(Enumerable.Repeat(false, syntheticReader.FieldCount));
            }
            await rowWriter(syntheticReader, new GovernedResultInfo(synCols, synMasks), ct).ConfigureAwait(false);
            NotifyPageOutcome(request, user, tenantId, rewrite, isTruncated: false);
            return compiled.Sql;
        }

        // the binder dialect comes from the connection provider and must be the dialect the statement was compiled for.
        // An unmapped provider no longer skips the session initializer silently: it fails closed before a connection or command exists.
        if (!DataSourceProvider.TryResolveDialect(connOptions.Provider, out var connectionDialect) ||
            !SqlDialectMapper.TryToTargetDialect(connectionDialect, out var binderDialect) ||
            binderDialect != compiled.Dialect)
        {
            _logger?.LogError(
                "WebSQL refused to execute: the provider of data source {DataSource} does not map to the dialect {CompiledDialect} the statement was compiled for.",
                dsName, compiled.Dialect);
            throw new GovernedSqlException(GovernedSqlErrorCodes.CompilerInvariant, compiled.Dialect);
        }

        var binder = CompiledSqlBinders.For(binderDialect);

        await RefuseDmlWithoutTransactionAsync(tenantId, user, dsName, dmlContext, compiled, binderDialect).ConfigureAwait(false);

        var effectiveConnOptions = ResolveEffectiveConnectionOptions(connOptions, dmlContext.IsDml);
        long effectiveMaxAffectedRows = 0;

        if (dmlContext.IsDml)
        {
            effectiveMaxAffectedRows = await PrepareDmlExecutionLimitsAsync(tenantId, user, rewrite, ct).ConfigureAwait(false);

            // L-2: the audit key is resolved before the statement can write. A key that cannot be read fails the statement closed here,
            // not after the commit (a committed write without its audit record).
            _digester.EnsureKey();

            // Write-ahead: the required intent record (statement fingerprint and target tables, no values) exists before any
            // connection, transaction or statement. A failing audit store refuses the statement.
            await RecordDmlAuditAsync(tenantId, user, dsName, dmlContext, AuditEventTypes.WebSqlDmlIntent, "ALLOW", compiled, affectedRows: null, reason: null, synthetic: false, clientValues: clientValues).ConfigureAwait(false);
            dmlIntentRecorded = true;
        }

        var leases = await AcquireReadLeasesAsync(user, tenantId, rewrite, ct).ConfigureAwait(false);

        try
        {
            await using var connection = await _connectionFactory.CreateOpenConnectionAsync(effectiveConnOptions, ct).ConfigureAwait(false);
            DbTransaction? tx = null;
            bool txCompleted = false;
            try
            {
                var sessionSid = user.FindFirst(ClaimTypes.PrimarySid)?.Value
                                 ?? user.FindFirst("sub")?.Value;
                // Request a database-side read-only transaction explicitly only on user reads
                // (never on DML writes). DML keeps the default read-write session initialization.
                tx = dmlContext.IsDml
                    ? await _sessionInitializer.InitializeSessionAsync(
                        connection,
                        connectionDialect,
                        tenantId,
                        userSid: sessionSid,
                        purpose: null,
                        requireTransaction: true,
                        ct: ct).ConfigureAwait(false)
                    : await _sessionInitializer.InitializeSessionAsync(
                        connection,
                        connectionDialect,
                        tenantId,
                        AccessMode.ReadOnly,
                        userSid: sessionSid,
                        purpose: null,
                        requireTransaction: true,
                        ct: ct).ConfigureAwait(false);

                // SQLA-05: a per-request timeout (declarative endpoint header) can only tighten the global WebSQL timeout.
                int commandTimeout = Math.Max(1, _options.Value.WebSql.ExecutionTimeoutSeconds);
                if (request.TimeoutSeconds is > 0)
                {
                    commandTimeout = Math.Min(commandTimeout, request.TimeoutSeconds.Value);
                }

                if (Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.TryGetCurrent(out var activeScopeLease))
                {
                    commandTimeout = activeScopeLease.ClampTimeoutSeconds(commandTimeout);
                }

                if (dmlContext.IsDml)
                {
                    // the session initializer gives no transaction on SQL Server and Oracle, so one is begun here. From the
                    // call on, the checked executor is the single owner of the completion (commit or rollback); this method only disposes it.
                    tx ??= await connection.BeginTransactionAsync(ct).ConfigureAwait(false);
                    txCompleted = true;

                    var limits = new CheckedDmlLimits(commandTimeout, effectiveMaxAffectedRows);
                    int affectedRows;
                    try
                    {
                        var checkedTx = tx;
                        affectedRows = await _executionGuard.RunAsync(
                            connection,
                            TimeSpan.FromSeconds(commandTimeout),
                            () => CompiledSqlBinders.CheckedExecutorFor(binderDialect).ExecuteInTransactionAsync(
                                checkedTx,
                                compiled,
                                clientValues,
                                limits,
                                (affected, token) => OnBeforeDmlCommitAsync(tenantId, user, dsName, dmlContext, compiled, clientValues, affected, token),
                                ct),
                            ct).ConfigureAwait(false);
                        deliveredOrAffectedRows = affectedRows;
                    }
                    catch (Exception dmlEx)
                    {
                        bool rejected = dmlEx is DmlAffectedRowsLimitException
                            or DmlCheckOptionViolationException
                            or Autheris.Application.Policy.WriteGrants.WriteBudgetExhaustedException;
                        try
                        {
                            await RecordDmlAuditAsync(
                                tenantId, user, dsName, dmlContext,
                                rejected ? AuditEventTypes.WebSqlDmlRejected : AuditEventTypes.WebSqlDmlFailed, "DENY", compiled,
                                affectedRows: null, reason: rejected ? ErrorCodeOf(dmlEx) : dmlEx.GetType().Name, synthetic: false,
                                denial: rejected ? DmlDenyCodes.Classify(dmlEx) : null).ConfigureAwait(false);
                            DmlRejectionAudit.MarkAudited(dmlEx);
                        }
                        catch (Exception auditEx)
                        {
                            // The statement's own failure is what the caller must see, not a failure of its audit (the intent record exists).
                            GatewayDiagnostics.DmlAuditFailedCounter.Add(1);
                            _logger?.LogCritical(auditEx, "WebSQL DML failure audit could not be written on data source {DataSource}.", dsName);
                        }

                        throw;
                    }

                    using var emptyTable = new DataTable();
                    using var emptyReader = emptyTable.CreateDataReader();
                    await rowWriter(emptyReader, new GovernedResultInfo(Array.Empty<SqlResultColumn>(), ImmutableArray<bool>.Empty), ct).ConfigureAwait(false);
                    return compiled.Sql;
                }

                await using var command = connection.CreateCommand();
                if (tx != null)
                {
                    command.Transaction = tx;
                }

                command.CommandTimeout = commandTimeout;
                binder.Bind(command, compiled, clientValues);

                // the execution and the streaming of the rows run under the provider guard.
                bool isTruncated = false;
                KeysetCaptureReader? keysetCapture = null;
                using var commandCancelReg = ct.CanBeCanceled
                    ? ct.Register(static state => { try { ((DbCommand)state!).Cancel(); } catch { } }, command)
                    : default;
                await _executionGuard.RunAsync(
                    connection,
                    TimeSpan.FromSeconds(commandTimeout),
                    async () =>
                    {
                        await using (var rawReader = await command.ExecuteReaderAsync(CommandBehavior.SequentialAccess, ct).ConfigureAwait(false))
                        {
                            var (reader, maskArray) = WrapMetricViewGroupSizeReader(rawReader, rewrite, compiled.OutputColumnMasks, compiled.Dialect);
                            var columns = SqlResultColumns.Describe(reader);
                            if (maskArray.IsDefault || (reader.FieldCount > 0 && maskArray.Length != reader.FieldCount))
                            {
                                throw new GovernedSqlException(GovernedSqlErrorCodes.CompilerInvariant, compiled.Dialect);
                            }
                            var info = new GovernedResultInfo(columns, reader.FieldCount == 0 ? ImmutableArray<bool>.Empty : maskArray);
                            var limitedReader = rewrite.DeliveredRowLimit > 0 ? new RowLimitedDataReader(reader, rewrite.DeliveredRowLimit) : null;
                            var toWrite = cacheFill is { IsLeader: true } ? await PrepareResultCacheReaderAsync(cacheFill, limitedReader ?? reader, info, ct).ConfigureAwait(false) : limitedReader ?? reader;
                            keysetCapture = KeysetCaptureFor(request, pageRewrite, toWrite);
                            await rowWriter(keysetCapture ?? (DbDataReader)toWrite, info, ct).ConfigureAwait(false);
                            if (limitedReader != null)
                            {
                                deliveredOrAffectedRows = limitedReader.DeliveredRows;
                                isTruncated = limitedReader.HasMoreRows;
                            }

                            isTruncated = cacheFill?.WindowHasMoreRows ?? isTruncated;
                        }

                        return true;
                    },
                    ct).ConfigureAwait(false);

                await CommitResultCacheAsync(cacheFill, dsName, ct).ConfigureAwait(false);
                NotifyPageOutcome(request, user, tenantId, rewrite, isTruncated, keysetCapture);
                if (command is Autheris.Application.Usage.ISourceExecutionStatsProvider statsProvider &&
                    statsProvider.LastExecutionStats is { } sourceStats)
                {
                    request.OnSourceStats?.Invoke(sourceStats);
                }
                return compiled.Sql;
            }
            catch
            {
                if (tx != null && !txCompleted)
                {
                    try
                    {
                        await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception rbEx)
                    {
                        _logger?.LogWarning(rbEx, "Failed to rollback WebSQL transaction.");
                    }

                    txCompleted = true;
                }

                throw;
            }
            finally
            {
                if (tx != null)
                {
                    // User reads always roll back before tx/connection disposal so Oracle/PostgreSQL
                    // pooled connections never retain an active SET TRANSACTION READ ONLY transaction.
                    if (!dmlContext.IsDml && !txCompleted)
                    {
                        try
                        {
                            await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                        }
                        catch (Exception rbEx)
                        {
                            _logger?.LogWarning(rbEx, "Failed to rollback read-only WebSQL transaction.");
                        }

                        txCompleted = true;
                    }

                    await tx.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex)
        {
            // A driver error is reduced to a stable code first; the original is logged server-side only (see SanitizeProviderError).
            var sanitized = NameUnknownColumn(SanitizeProviderError(ex, binderDialect, dsName, BindsValueFromTheCaller(compiled, clientValues)), rewrite.ColumnProbe, binderDialect);
            var reported = sanitized ?? ex;

            if (!dmlContext.IsDml)
            {
                var (redactedOriginalSql, originalSqlHash) = _digester.Anonymize(request.Sql);
                var userSid = user.GetUserSid() ?? new Sid("anonymous");
                // the stable code and the exception type, never ex.Message (a driver message can carry key values).
                var failureDetails = new AuditDetailsBuilder()
                    .WithField("originalSql", redactedOriginalSql)
                    .WithField("originalSqlHash", originalSqlHash)
                    .WithField("dataSource", dsName)
                    .WithField("reasonCode", (ex is OperationCanceledException && ct.IsCancellationRequested) ? "CLIENT_ABORTED" : ex.GetType().Name)
                    .WithField("errorCode", ErrorCodeOf(reported))
                    .WithField("errorType", ex.GetType().Name);
                if (compiled.HasRecursiveCte)
                {
                    failureDetails.WithField("recursiveCte", true);   // failure, timeout and limit audits carry the flag too
                }

                var detailsJson = failureDetails.Build();

                // Best effort: the statement's own error surface wins over a failing audit store (counted as tier=best_effort).
                await _auditWriter.RecordBestEffortAsync(new AuditLogEntry
                {
                    TenantId = tenantId,
                    EventType = AuditEventTypes.QueryExecutionError,
                    ActorSid = userSid,
                    TargetTable = dsName,
                    Decision = "ERROR",
                    TraceId = TraceContextResolver.GetCurrentTraceId(),
                    DetailsJson = detailsJson
                }, CancellationToken.None).ConfigureAwait(false);
            }
            else if (!DmlRejectionAudit.IsAudited(ex) && !(ex is OperationCanceledException && ct.IsCancellationRequested))
            {
                // A DML statement stopped before its checked execution (transport gate, cost admission, write connection, write budget,
                // provider mapping) is a refusal; after the intent record it is a failure. Either way it has its own record.
                await RecordUnauditedDmlStopAsync(tenantId, user, dsName, dmlContext, compiled, ex, reported, dmlIntentRecorded).ConfigureAwait(false);
            }

            if (sanitized is not null)
            {
                if (DmlRejectionAudit.IsAudited(ex))
                {
                    DmlRejectionAudit.MarkAudited(sanitized);
                }

                throw sanitized;
            }

            throw;
        }
        finally
        {
            if (leases != null)
            {
                foreach (var lease in leases)
                {
                    lease.Dispose();
                }
            }
        }
        }
        catch
        {
            executionFailed = true;
            throw;
        }
        finally
        {
            executionSw.Stop();
            cacheFill?.Dispose();
            await SettleCostAsync(admission, deliveredOrAffectedRows, executionSw.Elapsed.TotalSeconds, executionFailed, servedFromCache || cacheFill is { Served: true }).ConfigureAwait(false);
        }
    }
}
