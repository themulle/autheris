namespace Autheris.Api.Endpoints;

using Autheris.Application.Common;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Serialization;
using Autheris.Application.Common.Serialization;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ResultCache;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public static partial class WebSqlEndpoints
{
    /// <summary>#293: fixed texts; never the JSON parser message, a property path or a.NET type name.</summary>
    internal const string InvalidRequestBodyMessage = "The request body must be a JSON object with a string 'sql' and an optional 'parameters' object of scalar values.";
    internal const string MissingSqlMessage = "A non-empty SQL statement is required.";

    private const string InvalidResultCacheOptionMessage =
        "The 'resultCache' option must be 'default', 'bypass', or an object with optional non-negative integer 'maxAgeSeconds' and boolean 'store'.";

    internal const string DuplicateParameterNameMessage = "A parameter name is repeated; names are compared without case and without a leading @.";

    /// <summary>True when two keys name the same parameter after the leading @ is dropped and case is ignored.</summary>
    internal static bool HasCaseOnlyDuplicateParameterNames(IReadOnlyDictionary<string, object?>? parameters) =>
        WebSqlParameterValues.HasCaseOnlyDuplicateNames(parameters);

    internal readonly record struct WebSqlResultCacheOption(WebSqlResultCacheMode Mode, int? MaxAgeSeconds, bool Store);

    /// <summary>
    /// Parses the optional result cache request option: <c>null</c>/<c>"default"</c>, <c>"bypass"</c> (alias for
    /// <c>{ "maxAgeSeconds": 0 }</c>), or an object <c>{ "maxAgeSeconds"?: int >= 0, "store"?: bool }</c>.
    /// </summary>
    internal static bool TryParseResultCacheOption(JsonElement? element, out WebSqlResultCacheOption option)
    {
        option = new WebSqlResultCacheOption(WebSqlResultCacheMode.Default, null, true);
        if (element is not { } value || value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
        {
            return true;
        }

        if (value.ValueKind == JsonValueKind.String)
        {
            var text = value.GetString();
            if (string.Equals(text, "default", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (string.Equals(text, "bypass", StringComparison.OrdinalIgnoreCase))
            {
                option = new WebSqlResultCacheOption(WebSqlResultCacheMode.Bypass, 0, true);
                return true;
            }

            return false;
        }

        if (value.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        int? maxAgeSeconds = null;
        bool store = true;
        bool seenMaxAge = false;
        bool seenStore = false;

        foreach (var member in value.EnumerateObject())
        {
            if (string.Equals(member.Name, "maxAgeSeconds", StringComparison.OrdinalIgnoreCase))
            {
                if (seenMaxAge)
                {
                    return false;
                }

                seenMaxAge = true;
                if (member.Value.ValueKind != JsonValueKind.Number || !member.Value.TryGetInt32(out var seconds) || seconds < 0)
                {
                    return false;
                }

                maxAgeSeconds = seconds;
            }
            else if (string.Equals(member.Name, "store", StringComparison.OrdinalIgnoreCase))
            {
                if (seenStore)
                {
                    return false;
                }

                seenStore = true;
                if (member.Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                {
                    return false;
                }

                store = member.Value.GetBoolean();
            }
            else
            {
                return false;
            }
        }

        var mode = maxAgeSeconds == 0 && store ? WebSqlResultCacheMode.Bypass : WebSqlResultCacheMode.Default;
        option = new WebSqlResultCacheOption(mode, maxAgeSeconds, store);
        return true;
    }

    internal static bool IsParquetOutput(HttpRequest request) =>
        ParquetContentNegotiation.IsParquetRequested(request) ||
        string.Equals(request.Query["format"], "parquet", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Reads the request option <c>maskedAggregates</c>. Null when the request was answered with 400: another value than the string "null", or
    /// the option together with an output that loses the masked flag of a column (CALL, materialization, a query on a materialized result,
    /// Parquet).
    /// </summary>
    internal static async Task<TrinoSqlEngine.MaskedAggregateMode?> TryReadMaskedAggregatesAsync(
        HttpContext httpContext, string sql, WebSqlRequestDto? bodyDto, CancellationToken ct, bool materializes = false)
    {
        if (!MaskedAggregatesOption.TryParse(bodyDto?.MaskedAggregates, out var mode))
        {
            await WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, MaskedAggregatesOption.InvalidMessage, ct).ConfigureAwait(false);
            return null;
        }

        if (mode != TrinoSqlEngine.MaskedAggregateMode.Refuse &&
            (materializes || bodyDto?.Materialize == true ||
             (bodyDto?.DryRun != true && IsParquetOutput(httpContext.Request)) ||
             Autheris.Application.Procedures.Services.WebSqlProcedureCallParser.IsCallStatement(sql) ||
             ReadsMaterializedResult(sql)))
        {
            await WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, MaskedAggregatesOption.CombinationMessage, ct).ConfigureAwait(false);
            return null;
        }

        return mode;
    }

    private static bool ReadsMaterializedResult(string sql)
    {
        try
        {
            return Autheris.Application.Sql.Materialization.WebSqlMaterializationSqlRewriter.TryExtractMaterializationReference(sql, out _, out _);
        }
        catch (WebSqlPolicyException)
        {
            return true;   // a refused reference is still one
        }
    }

    internal static void WriteResultCacheField(Utf8JsonWriter writer, WebSqlResultCacheOutcome outcome)
    {
        writer.WriteStartObject("resultCache");
        writer.WriteString("status", outcome.Status switch
        {
            WebSqlResultCacheStatus.Hit => "hit",
            WebSqlResultCacheStatus.Miss => "miss",
            WebSqlResultCacheStatus.Store => "store",
            WebSqlResultCacheStatus.Bypass => "bypass",
            _ => "ineligible"
        });
        if (outcome.AgeSeconds is { } age)
        {
            writer.WriteNumber("ageSeconds", age);
        }

        if (!string.IsNullOrEmpty(outcome.Reason))
        {
            writer.WriteString("reason", outcome.Reason);
        }

        writer.WriteEndObject();
    }

    internal static async Task WriteRequestValidationErrorAsync(HttpContext httpContext, string code, string message, CancellationToken ct)
    {
        await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, code, message, ct);
    }

    /// <summary>unknown and not-owned statements answer the same fixed bytes (NL-SC-22/28); the statement id is not echoed.</summary>
    private static Task StatementNotFoundAsync(HttpContext httpContext) =>
        ApiProblems.Indistinguishable(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "Statement not found or expired.").ExecuteAsync(httpContext);

    internal static DataSourceTransportFlags ResolveIngress(HttpContext httpContext)
    {
        var ingressContext = httpContext.RequestServices?.GetService<Autheris.Application.DataSources.IIngressTransportContext>();
        if (ingressContext != null && ingressContext.Current != DataSourceTransportFlags.None)
        {
            return ingressContext.Current;
        }

        var endpoint = httpContext.GetEndpoint();
        if (endpoint != null)
        {
            var metadata = endpoint.Metadata.GetMetadata<IngressTransportMetadata>();
            if (metadata != null)
            {
                return metadata.Transport;
            }
        }

        if (ingressContext == null)
        {
            return DataSourceTransportFlags.WebSql;
        }

        return DataSourceTransportFlags.None;
    }

    internal static async Task HandleWebSqlRequest(
        HttpContext httpContext,
        IGovernedSqlExecutionService sqlService,
        IOptions<GatewayOptions> gatewayOptions,
        ILoggerFactory loggerFactory)
    {
        var logger = loggerFactory.CreateLogger("Autheris.Api.WebSql");
        var ct = httpContext.RequestAborted;
        var statementManager = httpContext.RequestServices?.GetService<IWebSqlStatementManager>();

        var ingress = ResolveIngress(httpContext);
        var transport = SqlTransports.ForIngress(ingress);
        if (transport == null)
        {
            await WriteWebSqlErrorAsync(httpContext, new Autheris.Domain.Exceptions.TransportNotAllowedException(null, ingress), logger, ct);
            return;
        }

        var parsed = await WebSqlRequestExecution.TryParseRequestAsync(httpContext, logger, ct).ConfigureAwait(false);
        if (parsed == null) return;
        var (sql, parameters, dataSource, bodyDto) = parsed;

        if (bodyDto?.DryRun == true)
        {
            await HandleWebSqlDryRunAsync(httpContext, sql, dataSource, bodyDto, logger, ct, parameters, transport, gatewayOptions, parsed.MaskedAggregates).ConfigureAwait(false);
            return;
        }

        if (Autheris.Application.Procedures.Services.WebSqlProcedureCallParser.IsCallStatement(sql))
        {
            await HandleWebSqlProcedureCallAsync(httpContext, sql, parameters, bodyDto, gatewayOptions, logger, ct).ConfigureAwait(false);
            return;
        }

        var user = httpContext.User;
        var viewOutcome = await WebSqlRequestExecution.TryComposeViewAsync(httpContext, user, ingress, sql, dataSource, bodyDto, gatewayOptions, ct).ConfigureAwait(false);
        if (!viewOutcome.Ok) return;
        sql = viewOutcome.Sql;
        var viewPlan = viewOutcome.ViewPlan;

        if (!TryParseResultCacheOption(bodyDto?.ResultCache, out var resultCacheOption))
        {
            await WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, InvalidResultCacheOptionMessage, ct);
            return;
        }

        bool formatArrays = httpContext.Request.Query.TryGetValue("format", out var formatVal) &&
                            string.Equals(formatVal.ToString(), "arrays", StringComparison.OrdinalIgnoreCase);

        var stepUpContext = httpContext.RequestServices?.GetService<Autheris.Application.Security.IHitLStepUpTicketContext>();

        var materializationService = httpContext.RequestServices?.GetService<Autheris.Application.Sql.Materialization.IWebSqlMaterializationService>();
        if (bodyDto?.Materialize == true)
        {
            var materialized = await ExecuteMaterializeCoreAsync(httpContext, materializationService, sql, parameters, dataSource, transport, user, logger, ct).ConfigureAwait(false);
            await materialized.ExecuteAsync(httpContext).ConfigureAwait(false);
            return;
        }

        if (await WebSqlRequestExecution.TryHandleMaterializedFollowUpAsync(httpContext, materializationService, sql, bodyDto, formatArrays, user, logger, ct).ConfigureAwait(false))
            return;

        TimeSpan? waitTimeout = httpContext.Request.Query.TryGetValue("wait_timeout", out var queryVal) && !string.IsNullOrWhiteSpace(queryVal)
            ? ParseDuration(queryVal.ToString().Trim())
            : null;

        var webSqlOptions = gatewayOptions.Value.WebSql ?? new WebSqlOptions();
        var (dmlHandled, idempotencyLease) = await TryGuardDmlRequestAsync(
            httpContext, sql, dataSource, parameters, gatewayOptions.Value.IsWebSqlDmlAllowed, webSqlOptions.WriteIdempotencyTtlSeconds, logger, ct);
        if (dmlHandled) return;

        var pageReq = bodyDto?.Page;
        var nextTok = bodyDto?.Next;
        bool isPagingRequested = pageReq != null || nextTok != null;
        if (isPagingRequested && !await WebSqlRequestExecution.TryValidatePagingAsync(httpContext, webSqlOptions, pageReq, nextTok, waitTimeout, viewPlan, logger, ct).ConfigureAwait(false))
            return;

        SqlPageWindow? pageWindow = pageReq?.Size != null
            ? new SqlPageWindow(pageReq.Offset ?? 0, pageReq.Size.Value, checked((int)(((pageReq.Offset ?? 0) / pageReq.Size.Value) + 1)))
            : null;

        IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>? indexHints = null;
        GovernedSqlPageOutcome? pageOutcome = null;
        var governedRequest = new GovernedSqlQueryRequest(
            sql, parameters, dataSource, Transport: transport, RowLimit: SqlRowLimit.For(webSqlOptions),
            Page: pageWindow, NextToken: nextTok,
            OnPageOutcome: isPagingRequested ? outcome => pageOutcome = outcome : null,
            OnIndexHints: hints => indexHints = hints)
        {
            StepUpTicketId = stepUpContext?.SuppliedTicketId,
            StepUpOutputKind = IsParquetOutput(httpContext.Request) ? "parquet" : null,
            MaskedAggregates = parsed.MaskedAggregates
        };

        if (viewPlan != null)
        {
            if (viewPlan.CountSql != null && (waitTimeout != null || IsParquetOutput(httpContext.Request)))
            {
                await WriteRequestValidationErrorAsync(httpContext, Autheris.Application.Sql.View.WebSqlViewException.ErrorCode,
                    "view.totalCount is only available for a plain JSON response without wait_timeout.", ct);
                return;
            }

            governedRequest = viewPlan.Apply(governedRequest);
        }

        // One approval covers the whole operation: the statement with its parameters, data source and output form. The count query
        // and the page query of a structured view, and every later read of this request, share it.
        governedRequest.BindStepUpOperation(stepUpContext);

        if (waitTimeout != null)
        {
            await WebSqlRequestExecution.HandleAsyncStatementSubmissionAsync(httpContext, statementManager, governedRequest, user, waitTimeout.Value, ingress, dataSource, idempotencyLease, logger, ct).ConfigureAwait(false);
            return;
        }

        if (await WebSqlRequestExecution.TryHandleParquetOrNegotiationAsync(httpContext, sqlService, gatewayOptions, logger, governedRequest, user, idempotencyLease, resultCacheOption, isPagingRequested, ct).ConfigureAwait(false))
            return;

        await WebSqlRequestExecution.ExecutePlainJsonAsync(
            httpContext, sqlService, webSqlOptions, governedRequest, viewPlan, bodyDto, user, dataSource, formatArrays,
            resultCacheOption, idempotencyLease, () => pageOutcome, () => indexHints, logger, ct).ConfigureAwait(false);
    }

    internal static void WriteSemanticMetadata(Utf8JsonWriter writer, Autheris.Application.Analytics.Semantic.SemanticExecutionMetadata meta)
    {
        writer.WriteStartObject("semantic");
        writer.WriteBoolean("certified", meta.Certified);
        writer.WriteString("backend", meta.Backend);
        writer.WriteString("enforcement", meta.Enforcement);
        writer.WriteString("manifestVersion", meta.ManifestVersion);
        writer.WriteBoolean("suppressed", meta.Suppressed);
        writer.WriteNumber("suppressedGroupsCount", meta.SuppressedGroupsCount);
        writer.WriteNumber("minimumGroupSize", meta.MinimumGroupSize);
        if (meta.UncertifiedColumns.Count > 0)
        {
            writer.WriteStartArray("uncertifiedColumns");
            foreach (var col in meta.UncertifiedColumns)
            {
                writer.WriteStringValue(col);
            }

            writer.WriteEndArray();
        }

        writer.WriteEndObject();
    }

    internal static Autheris.Application.Sql.Tree.SqlDatasetFactsContext BuildDatasetFactsContext(IServiceProvider? services) =>
        services is null
            ? new Autheris.Application.Sql.Tree.SqlDatasetFactsContext()
            : new Autheris.Application.Sql.Tree.SqlDatasetFactsContext(
                ProtectionProvider: services.GetService<Autheris.Application.Common.Interfaces.IProtectionSnapshotProvider>(),
                ProcedureRegistry: services.GetService<Autheris.Application.Procedures.Interfaces.IProcedureRegistry>(),
                ProductRepository: services.GetService<Autheris.Application.Products.IDataProductRepository>(),
                SemanticCatalog: services.GetService<Autheris.Application.Catalog.Semantic.ISemanticCatalogService>(),
                MetadataRepository: services.GetService<Autheris.Application.Common.Interfaces.ITableMetadataRepository>());

    /// <summary>
    /// F-DATA-01: Executes the governed statement and returns the result set as Apache Parquet. The rows are taken from the
    /// same governed reader as the JSON path (RLS, masking, consent applied in the rewritten SQL); the conversion is a pure
    /// output transformation. SEC M-10: nothing is written before the result arrives, so policy errors keep their status.
    /// </summary>
    internal static async Task HandleParquetWebSqlRequestAsync(
        HttpContext httpContext,
        IGovernedSqlExecutionService sqlService,
        IOptions<GatewayOptions> gatewayOptions,
        ILogger logger,
        GovernedSqlQueryRequest governedRequest,
        ClaimsPrincipal user,
        WebSqlResultCacheOption? resultCacheOption,
        CancellationToken ct)
    {
        var parquetService = httpContext.RequestServices?.GetService<IParquetExportService>();
        if (await ParquetResponseWriter.TryRejectUnavailableAsync(httpContext, parquetService, ct))
        {
            return;
        }

        var configuredMaxRows = gatewayOptions.Value.ParquetEgress.MaxRowsPerFile;
        var maxRows = configuredMaxRows > 0 ? configuredMaxRows : 100000;

        // Row limits of the Parquet transport (Gateway:RowLimits:Parquet, falling back to WebSql).
        var rowLimit = SqlRowLimit.For(gatewayOptions.Value.WebSql ?? new WebSqlOptions(), gatewayOptions.Value.RowLimits?.Parquet);
        governedRequest = governedRequest with { RowLimit = rowLimit };
        if (resultCacheOption is { } cacheOption && (gatewayOptions.Value.WebSql?.ResultCacheMaxMegabytes ?? 0) > 0)
        {
            governedRequest = governedRequest with
            {
                ResultCache = new WebSqlResultCacheRequest(
                    cacheOption.Mode,
                    "parquet",
                    null,
                    cacheOption.MaxAgeSeconds,
                    cacheOption.Store)
            };
        }

        bool rowLimitCut = false;

        // The rows are buffered until the Parquet file is written: they count in the in-flight byte budget until then.
        using var inFlight = httpContext.RequestServices?.GetService<Autheris.Application.Runtime.Budgets.GlobalInFlightByteBudget>()?.OpenReservation();
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        string[] columnNames = Array.Empty<string>();

        try
        {
            await sqlService.ExecuteGovernedQueryAsync(
                governedRequest,
                user,
                async (reader, _, token) =>
                {
                    int fieldCount = reader.FieldCount;
                    columnNames = SqlResultColumns.UniqueNames(reader);

                    // At most MaxRowsPerFile + 1 rows are read: the extra row only marks the export as truncated
                    // (X-Export-Truncated: true); the remaining result set is never materialized.
                    while (rows.Count <= maxRows && await reader.ReadAsync(token))
                    {
                        var row = new Dictionary<string, object?>(fieldCount, StringComparer.Ordinal);
                        for (int i = 0; i < fieldCount; i++)
                        {
                            var value = ResultByteBudget.StreamingValueDefault.ReadBoundedValue(reader, i);
                            inFlight?.ChargeValue(value);
                            row[columnNames[i]] = value;
                        }
                        rows.Add(row);
                    }

                    // WebSQL findings 2.4/4.2: the row limit cut the result (probe row existed) before the file limit.
                    rowLimitCut = reader is IRowLimitProbe { HasMoreRows: true };
                },
                ct);

            // An empty result (or no result set) is a Parquet file with zero rows and the result columns.
            await ParquetResponseWriter.WriteAsync(httpContext, parquetService!, "websql", rows, columnNames, ct, rowLimitCut);
        }
        catch (Exception ex)
        {
            await WriteWebSqlErrorAsync(httpContext, ex, logger, ct);
        }
    }

    internal static async Task HandleWebSqlStatementPollRequest(
        string statementId,
        HttpContext httpContext,
        IWebSqlStatementManager statementManager,
        ILoggerFactory loggerFactory)
    {
        var logger = loggerFactory.CreateLogger("Autheris.Api.WebSql");
        var ct = httpContext.RequestAborted;

        var ingress = ResolveIngress(httpContext);
        var transport = SqlTransports.ForIngress(ingress);
        if (transport == null)
        {
            await WriteWebSqlErrorAsync(httpContext, new Autheris.Domain.Exceptions.TransportNotAllowedException(null, ingress), logger, ct);
            return;
        }

        var user = httpContext.User;

        var callerIdentity = EndpointSecurity.GetCallerIdentity(httpContext);
        if (string.IsNullOrWhiteSpace(callerIdentity))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status401Unauthorized, ApiErrorCodes.Unauthorized, "A canonical user identity is required.", ct);
            return;
        }
        var owner = new Sid(callerIdentity);

        TimeSpan waitTimeout = TimeSpan.FromSeconds(5);
        if (httpContext.Request.Query.TryGetValue("wait_timeout", out var queryVal) && !string.IsNullOrWhiteSpace(queryVal))
        {
            waitTimeout = ParseDuration(queryVal.ToString().Trim());
        }

        if (string.IsNullOrWhiteSpace(statementId))
        {
            // A whitespace-only id names no statement: answer like an unknown one instead of reaching the manager's guard.
            await StatementNotFoundAsync(httpContext);
            return;
        }

        try
        {
            var status = await statementManager.GetStatusOrWaitAsync(
                statementId, user, owner, waitTimeout,
                ingress,
                ct);
            await WriteWebSqlStatementResponseAsync(httpContext, status, ct);
            statementManager.ResultDelivered(status); // the response holds every row
        }
        catch (KeyNotFoundException)
        {
            await StatementNotFoundAsync(httpContext);
        }
        catch (SecurityException ex)
        {
            // Uniform 404 response to eliminate the enumeration oracle
            logger.Warning(ex, "Unauthorized statement access attempt for {StatementId}", statementId);
            await StatementNotFoundAsync(httpContext);
        }
        catch (Exception ex)
        {
            logger.Error(ex, "Failed to poll statement {StatementId}", statementId);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError, GenericServerErrorMessage, ct);
        }
    }

    internal static async Task HandleWebSqlStatementCancelRequest(
        string statementId,
        HttpContext httpContext,
        IWebSqlStatementManager statementManager)
    {
        var ct = httpContext.RequestAborted;

        var ingress = ResolveIngress(httpContext);
        var transport = SqlTransports.ForIngress(ingress);
        if (transport == null)
        {
            var logger = httpContext.RequestServices?.GetService<ILoggerFactory>()?.CreateLogger("Autheris.Api.WebSql") ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
            await WriteWebSqlErrorAsync(httpContext, new Autheris.Domain.Exceptions.TransportNotAllowedException(null, ingress), logger, ct);
            return;
        }

        var user = httpContext.User;

        var callerIdentity = EndpointSecurity.GetCallerIdentity(httpContext);
        if (string.IsNullOrWhiteSpace(callerIdentity))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status401Unauthorized, ApiErrorCodes.Unauthorized, "A canonical user identity is required.", ct);
            return;
        }
        var owner = new Sid(callerIdentity);

        try
        {
            // A whitespace-only id names no statement: it answers like an unknown one instead of reaching the manager's guard.
            bool canceled = !string.IsNullOrWhiteSpace(statementId)
                && await statementManager.CancelStatementAsync(statementId, user, owner, ct);
            if (!canceled)
            {
                httpContext.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            httpContext.Response.StatusCode = StatusCodes.Status204NoContent;
        }
        catch (SecurityException)
        {
            // Uniform 404 response to eliminate the enumeration oracle
            httpContext.Response.StatusCode = StatusCodes.Status404NotFound;
        }
    }
}
