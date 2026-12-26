namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Serialization;
using Autheris.Application.Common;
using Autheris.Application.Common.Serialization;
using Autheris.Application.Runtime.Budgets;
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

internal static class WebSqlRequestExecution
{
    internal sealed record ParsedWebSqlRequest(
        string Sql,
        Dictionary<string, object?>? Parameters,
        string? DataSource,
        WebSqlEndpoints.WebSqlRequestDto? BodyDto)
    {
        /// <summary>The validated option <c>maskedAggregates</c> (never set together with an output that loses the masked flag).</summary>
        public TrinoSqlEngine.MaskedAggregateMode MaskedAggregates { get; init; }
    }

    internal static async Task<ParsedWebSqlRequest?> TryParseRequestAsync(
        HttpContext httpContext,
        ILogger logger,
        CancellationToken ct)
    {
        var (rawBody, bodyError) = await EndpointSecurity.TryReadBodyAsync(
            httpContext.Request, 2 * 1024 * 1024, "Request body exceeds maximum size limit (2 MB).", ct).ConfigureAwait(false);
        if (bodyError != null)
        {
            await bodyError.ExecuteAsync(httpContext).ConfigureAwait(false);
            return null;
        }

        string? sql;
        Dictionary<string, object?>? parameters = null;
        string? dataSource = null;
        WebSqlEndpoints.WebSqlRequestDto? bodyDto = null;
        var contentType = httpContext.Request.ContentType ?? string.Empty;
        if (contentType.Contains("text/plain", StringComparison.OrdinalIgnoreCase) ||
            contentType.Contains("application/sql", StringComparison.OrdinalIgnoreCase))
        {
            sql = rawBody;
        }
        else
        {
            try
            {
                bodyDto = JsonSerializer.Deserialize<WebSqlEndpoints.WebSqlRequestDto>(rawBody!, WebSqlEndpoints.JsonOptions);
                sql = bodyDto?.Sql;
                parameters = bodyDto?.Parameters;
                dataSource = bodyDto?.DataSource;
            }
            catch (JsonException ex)
            {
                // Parser details stay in the server log.
                logger.Warning(ex, "WebSQL request body is not valid JSON. TraceId={TraceId}", httpContext.TraceIdentifier);
                await WebSqlEndpoints.WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.InvalidJson, WebSqlEndpoints.InvalidRequestBodyMessage, ct);
                return null;
            }
        }

        if (string.IsNullOrWhiteSpace(sql))
        {
            await WebSqlEndpoints.WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.MissingRequiredField, WebSqlEndpoints.MissingSqlMessage, ct);
            return null;
        }

        if (WebSqlEndpoints.HasCaseOnlyDuplicateParameterNames(parameters))
        {
            // Two spellings of one name are ambiguous; the names are not echoed.
            await WebSqlEndpoints.WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, WebSqlEndpoints.DuplicateParameterNameMessage, ct);
            return null;
        }

        if (await WebSqlEndpoints.TryReadMaskedAggregatesAsync(httpContext, sql, bodyDto, ct).ConfigureAwait(false) is not { } maskedAggregates)
        {
            return null;
        }

        return new ParsedWebSqlRequest(sql, parameters, dataSource, bodyDto) { MaskedAggregates = maskedAggregates };
    }

    internal static async Task<(bool Ok, string Sql, Autheris.Application.Sql.View.WebSqlViewPlan? ViewPlan)> TryComposeViewAsync(
        HttpContext httpContext,
        ClaimsPrincipal user,
        DataSourceTransportFlags ingress,
        string sql,
        string? dataSource,
        WebSqlEndpoints.WebSqlRequestDto? bodyDto,
        IOptions<GatewayOptions> gatewayOptions,
        CancellationToken ct)
    {
        if (bodyDto?.View is not { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) } viewElement)
        {
            return (true, sql, null);
        }

        if (Autheris.Application.Sql.View.WebSqlViewScopePolicy.IsViewDisabled(user, gatewayOptions.Value.GraphQL?.TableRootsOnlyScopes))
        {
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status403Forbidden,
                Autheris.Application.Sql.View.WebSqlViewException.ViewNotAllowedCode,
                Autheris.Application.Sql.View.WebSqlViewScopePolicy.RefusalMessage,
                ct);
            return (false, sql, null);
        }

        var tableRepo = httpContext.RequestServices?.GetService<Autheris.Application.Common.Interfaces.ITableMetadataRepository>();
        var decisionPoint = httpContext.RequestServices?.GetService<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>();
        var clientIp = httpContext.RequestServices?.GetService<Autheris.Application.Common.Interfaces.IClientIpResolver>()?.ResolveClientIp();
        var accessTransport = ingress switch
        {
            DataSourceTransportFlags.Trino => Autheris.Application.Policy.Pdp.AccessTransport.Trino,
            DataSourceTransportFlags.Mcp => Autheris.Application.Policy.Pdp.AccessTransport.Mcp,
            DataSourceTransportFlags.Rest or DataSourceTransportFlags.GraphQL or DataSourceTransportFlags.OData => Autheris.Application.Policy.Pdp.AccessTransport.Rest,
            _ => Autheris.Application.Policy.Pdp.AccessTransport.WebSql
        };
        var effectiveViewDataSource = dataSource ?? gatewayOptions.Value.WebSql?.DefaultDataSourceName;
        bool viewPagingRequested = bodyDto?.Page != null || bodyDto?.Next != null;
        try
        {
            var viewPlan = await Autheris.Application.Sql.View.WebSqlViewComposer.PlanAsync(
                sql,
                viewElement,
                (parts, token) => Autheris.Application.Sql.View.WebSqlViewCatalogColumnResolver.ResolveAsync(
                    tableRepo, decisionPoint, user, accessTransport, effectiveViewDataSource, parts, clientIp, token),
                viewPagingRequested
                    ? (parts, token) => Autheris.Application.Sql.View.WebSqlViewCatalogColumnResolver.ResolvePrimaryKeyAsync(
                        tableRepo, decisionPoint, user, accessTransport, effectiveViewDataSource, parts, clientIp, token)
                    : null,
                ct).ConfigureAwait(false);
            return (true, viewPlan.Sql, viewPlan);
        }
        catch (Autheris.Application.Sql.View.WebSqlViewException ex)
        {
            await WebSqlEndpoints.WriteRequestValidationErrorAsync(httpContext, Autheris.Application.Sql.View.WebSqlViewException.ErrorCode, ex.UserMessage, ct);
            return (false, sql, null);
        }
    }

    internal static async Task<bool> TryHandleMaterializedFollowUpAsync(
        HttpContext httpContext,
        Autheris.Application.Sql.Materialization.IWebSqlMaterializationService? materializationService,
        string sql,
        WebSqlEndpoints.WebSqlRequestDto? bodyDto,
        bool formatArrays,
        ClaimsPrincipal user,
        ILogger logger,
        CancellationToken ct)
    {
        try
        {
            if (Autheris.Application.Sql.Materialization.WebSqlMaterializationSqlRewriter.TryExtractMaterializationReference(sql, out var matHandle, out var matRewrittenSql))
            {
                await WebSqlEndpoints.ExecuteMaterializedFollowUpAsync(httpContext, materializationService, matRewrittenSql, matHandle, bodyDto?.Page?.Size, formatArrays, user, logger, ct).ConfigureAwait(false);
                return true;
            }
        }
        catch (WebSqlPolicyException ex)
        {
            await WebSqlEndpoints.WriteWebSqlErrorAsync(httpContext, ex, logger, ct).ConfigureAwait(false);
            return true;
        }

        return false;
    }

    internal static async Task<bool> TryValidatePagingAsync(
        HttpContext httpContext,
        WebSqlOptions webSqlOptions,
        WebSqlEndpoints.WebSqlPageRequest? pageReq,
        string? nextTok,
        TimeSpan? waitTimeout,
        Autheris.Application.Sql.View.WebSqlViewPlan? viewPlan,
        ILogger logger,
        CancellationToken ct)
    {
        if (waitTimeout != null)
        {
            await WebSqlEndpoints.WriteWebSqlErrorAsync(httpContext, new TrinoSqlEngine.Ast.Emit.SqlPagingUnsupportedException(), logger, ct);
            return false;
        }

        var maxPageSize = Autheris.Application.Sql.Paging.WebSqlPagingLimits.MaxPageSize(webSqlOptions);
        if (pageReq != null)
        {
            if (pageReq.Size is null or < 1 || pageReq.Size > maxPageSize)
            {
                await WebSqlEndpoints.WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, $"Page size must be between 1 and {maxPageSize}.", ct);
                return false;
            }

            if (pageReq.Offset is { } requestedOffset)
            {
                if (viewPlan == null)
                {
                    await WebSqlEndpoints.WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, "page.offset is only supported together with view.", ct);
                    return false;
                }

                if (nextTok != null)
                {
                    await WebSqlEndpoints.WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, "page.offset cannot be combined with next.", ct);
                    return false;
                }

                long maxOffset = webSqlOptions.Paging?.MaxOffset ?? 10_000;
                if (requestedOffset < 0 || requestedOffset > maxOffset)
                {
                    await WebSqlEndpoints.WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, $"Page offset must be between 0 and {maxOffset}.", ct);
                    return false;
                }

                if (requestedOffset > 0 && !viewPlan.HasOrderBy)
                {
                    await WebSqlEndpoints.WriteRequestValidationErrorAsync(httpContext, Autheris.Application.Sql.View.WebSqlViewException.ErrorCode, "page.offset requires view.orderBy.", ct);
                    return false;
                }
            }
        }

        if (nextTok != null && nextTok.Length > Autheris.Application.Sql.Paging.WebSqlPageTokenCodec.MaxTokenLength)
        {
            await WebSqlEndpoints.WriteWebSqlErrorAsync(httpContext, new TrinoSqlEngine.Ast.Emit.SqlPagingTokenInvalidException(), logger, ct);
            return false;
        }

        return true;
    }

    internal static async Task HandleAsyncStatementSubmissionAsync(
        HttpContext httpContext,
        IWebSqlStatementManager? statementManager,
        GovernedSqlQueryRequest governedRequest,
        ClaimsPrincipal user,
        TimeSpan waitTimeout,
        DataSourceTransportFlags ingress,
        string? dataSource,
        DmlIdempotencyLease? idempotencyLease,
        ILogger logger,
        CancellationToken ct)
    {
        if (statementManager == null)
        {
            throw new GatewayNotImplementedException("WebSQL statement manager is not configured.");
        }

        var callerIdentity = EndpointSecurity.GetCallerIdentity(httpContext);
        if (string.IsNullOrWhiteSpace(callerIdentity))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status401Unauthorized, ApiErrorCodes.Unauthorized, "A canonical user identity is required.", ct);
            return;
        }

        var owner = new Sid(callerIdentity);
        bool submitted = false;
        try
        {
            var status = await statementManager.SubmitOrWaitAsync(governedRequest, user, owner, waitTimeout, ingress, ct);
            submitted = true;
            if (idempotencyLease != null && string.Equals(status.State, "FINISHED", StringComparison.Ordinal))
            {
                var originalBody = httpContext.Response.Body;
                using var capture = new MemoryStream();
                httpContext.Response.Body = capture;
                try
                {
                    await WebSqlEndpoints.WriteWebSqlStatementResponseAsync(httpContext, status, ct, isSubmit: true);
                }
                finally
                {
                    httpContext.Response.Body = originalBody;
                }

                string body = Encoding.UTF8.GetString(capture.GetBuffer(), 0, (int)capture.Length);
                await idempotencyLease.SaveOutcomeAsync(
                    httpContext.Response.StatusCode,
                    httpContext.Response.ContentType ?? "application/json; charset=utf-8",
                    body,
                    CancellationToken.None);
                capture.Position = 0;
                await capture.CopyToAsync(originalBody, ct);
                statementManager.ResultDelivered(status);
                return;
            }

            if (idempotencyLease != null && string.Equals(status.State, "FAILED", StringComparison.Ordinal) && DmlIdempotencyLease.IsRefusalBeforeExecution(status.Failure))
            {
                await idempotencyLease.ReleaseAsync();
            }

            await WebSqlEndpoints.WriteWebSqlStatementResponseAsync(httpContext, status, ct, isSubmit: true);
            statementManager.ResultDelivered(status);
        }
        catch (Exception ex)
        {
            if (idempotencyLease != null && !submitted)
            {
                await DmlRequestGuard.AuditUnauditedRejectionAsync(httpContext, ex, dataSource, logger);
                if (DmlIdempotencyLease.IsRefusalBeforeExecution(ex))
                {
                    await idempotencyLease.ReleaseAsync();
                }
            }

            await WebSqlEndpoints.WriteWebSqlErrorAsync(httpContext, ex, logger, ct);
        }
    }

    internal static async Task<bool> TryHandleParquetOrNegotiationAsync(
        HttpContext httpContext,
        IGovernedSqlExecutionService sqlService,
        IOptions<GatewayOptions> gatewayOptions,
        ILogger logger,
        GovernedSqlQueryRequest governedRequest,
        ClaimsPrincipal user,
        DmlIdempotencyLease? idempotencyLease,
        WebSqlEndpoints.WebSqlResultCacheOption resultCacheOption,
        bool isPagingRequested,
        CancellationToken ct)
    {
        bool isParquet = WebSqlEndpoints.IsParquetOutput(httpContext.Request);

        if (httpContext.Request.Headers.Accept.Count > 0)
        {
            var acceptEval = ParquetContentNegotiation.Evaluate(httpContext.Request);
            if (!acceptEval.ParquetPreferred && !acceptEval.HasJsonAlternative && !isParquet)
            {
                httpContext.Response.StatusCode = StatusCodes.Status406NotAcceptable;
                return true;
            }
        }

        if (!isParquet)
        {
            return false;
        }

        if (isPagingRequested)
        {
            await WebSqlEndpoints.WriteWebSqlErrorAsync(httpContext, new TrinoSqlEngine.Ast.Emit.SqlPagingUnsupportedException(), logger, ct);
            return true;
        }

        await WebSqlEndpoints.HandleParquetWebSqlRequestAsync(
            httpContext, sqlService, gatewayOptions, logger, governedRequest, user, idempotencyLease == null ? resultCacheOption : null, ct);
        return true;
    }

    internal static async Task ExecutePlainJsonAsync(
        HttpContext httpContext,
        IGovernedSqlExecutionService sqlService,
        WebSqlOptions webSqlOptions,
        GovernedSqlQueryRequest governedRequest,
        Autheris.Application.Sql.View.WebSqlViewPlan? viewPlan,
        WebSqlEndpoints.WebSqlRequestDto? bodyDto,
        ClaimsPrincipal user,
        string? dataSource,
        bool formatArrays,
        WebSqlEndpoints.WebSqlResultCacheOption resultCacheOption,
        DmlIdempotencyLease? idempotencyLease,
        Func<GovernedSqlPageOutcome?> getPageOutcome,
        Func<IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>?> getIndexHints,
        ILogger logger,
        CancellationToken ct)
    {
        IReadOnlyList<Autheris.Application.Sql.Tree.DatasetAccessFacts>? accessFacts = null;
        bool datasetFactsOn = bodyDto?.DatasetFacts == true && idempotencyLease == null;
        if (datasetFactsOn) governedRequest = governedRequest with { OnDatasetFacts = f => accessFacts = f };

        bool resultCacheOn = webSqlOptions.ResultCacheMaxMegabytes > 0 && idempotencyLease == null;
        WebSqlResultCacheOutcome? cacheOutcome = null;
        if (resultCacheOn)
        {
            governedRequest = governedRequest with
            {
                ResultCache = new WebSqlResultCacheRequest(resultCacheOption.Mode, "json", o => cacheOutcome = o, resultCacheOption.MaxAgeSeconds, resultCacheOption.Store)
            };
        }

        Autheris.Application.Analytics.Semantic.SemanticExecutionMetadata? semanticMetadata = null;
        governedRequest = governedRequest with { OnSemanticMetadata = m => semanticMetadata = m };

        Utf8JsonWriter? writer = null;
        MemoryStream? idempotencyBuffer = idempotencyLease != null ? new MemoryStream() : null;
        // Values held before a flush (the whole body while it is buffered for idempotency) count in the in-flight byte budget.
        using var inFlight = httpContext.RequestServices?.GetService<GlobalInFlightByteBudget>()?.OpenReservation();
        bool governedExecutionCompleted = false;
        try
        {
            long? totalCount = await ExecuteTotalCountAsync(sqlService, viewPlan, governedRequest, user, ct).ConfigureAwait(false);
            int rowCount = 0;
            bool truncated = false;
            await sqlService.ExecuteGovernedQueryAsync(governedRequest, user, async (reader, info, token) =>
            {
                var result = await WriteJsonResultAsync(httpContext, idempotencyBuffer ?? httpContext.Response.Body, reader, info, formatArrays, inFlight, releaseOnFlush: idempotencyBuffer == null, token).ConfigureAwait(false);
                writer = result.Writer;
                rowCount = result.RowCount;
                truncated = result.Truncated;
            }, ct);
            governedExecutionCompleted = true;

            writer ??= CreateEmptyJsonResultWriter(httpContext, idempotencyBuffer ?? httpContext.Response.Body);
            await FinalizeJsonResultAsync(
                httpContext, writer, user, rowCount, truncated, totalCount,
                getPageOutcome(), resultCacheOn ? cacheOutcome : null, datasetFactsOn, accessFacts,
                getIndexHints(), semanticMetadata, idempotencyBuffer, idempotencyLease, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            if (idempotencyLease != null && !governedExecutionCompleted)
            {
                await DmlRequestGuard.AuditUnauditedRejectionAsync(httpContext, ex, dataSource, logger);
                if (DmlIdempotencyLease.IsRefusalBeforeExecution(ex))
                {
                    await idempotencyLease.ReleaseAsync();
                }
            }

            writer?.Reset();
            await WebSqlEndpoints.WriteWebSqlErrorAsync(httpContext, ex, logger, ct);
        }
        finally
        {
            if (writer != null) await writer.DisposeAsync();
            idempotencyBuffer?.Dispose();
        }
    }

    private static async Task<long?> ExecuteTotalCountAsync(
        IGovernedSqlExecutionService sqlService,
        Autheris.Application.Sql.View.WebSqlViewPlan? viewPlan,
        GovernedSqlQueryRequest governedRequest,
        ClaimsPrincipal user,
        CancellationToken ct)
    {
        if (viewPlan?.ApplyCount(governedRequest) is not { } countRequest) return null;
        var countResult = await sqlService.ExecuteQueryBufferedAsync(countRequest, user, ct);
        return countResult.Rows.Count == 1 && countResult.Rows[0].Count == 1
            ? Convert.ToInt64(countResult.Rows[0].Values.First(), System.Globalization.CultureInfo.InvariantCulture)
            : throw new InvalidOperationException("The total count statement returned no single value.");
    }

    private static Utf8JsonWriter CreateEmptyJsonResultWriter(HttpContext httpContext, Stream targetStream)
    {
        httpContext.Response.StatusCode = StatusCodes.Status200OK;
        httpContext.Response.ContentType = "application/json; charset=utf-8";
        var w = new Utf8JsonWriter(targetStream);
        w.WriteStartObject();
        w.WriteStartArray("columns");
        w.WriteEndArray();
        w.WriteStartArray("rows");
        w.WriteEndArray();
        return w;
    }

    private static async Task FinalizeJsonResultAsync(
        HttpContext httpContext,
        Utf8JsonWriter writer,
        ClaimsPrincipal user,
        int rowCount,
        bool truncated,
        long? totalCount,
        GovernedSqlPageOutcome? pageOutcome,
        WebSqlResultCacheOutcome? cacheOutcome,
        bool datasetFactsOn,
        IReadOnlyList<Autheris.Application.Sql.Tree.DatasetAccessFacts>? accessFacts,
        IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>? indexHints,
        Autheris.Application.Analytics.Semantic.SemanticExecutionMetadata? semanticMetadata,
        MemoryStream? idempotencyBuffer,
        DmlIdempotencyLease? idempotencyLease,
        CancellationToken ct)
    {
        WebSqlResultJson.WritePaging(writer, rowCount, truncated, pageOutcome?.Page, pageOutcome?.NextToken, pageOutcome?.PagingUnavailable, totalCount);
        if (pageOutcome?.Page is not null)
        {
            httpContext.Features.Set(Autheris.Application.Mcp.Services.AgentPageResume.Within(pageOutcome.ResumeAfter, rowCount));
        }

        if (cacheOutcome is { } reportedCacheOutcome)
        {
            WebSqlEndpoints.WriteResultCacheField(writer, reportedCacheOutcome);
        }

        if (datasetFactsOn)
        {
            var tables = await Autheris.Application.Sql.Tree.SqlDatasetFacts.ResolveAsync(
                httpContext.RequestServices?.GetService<Autheris.Application.Catalog.Interfaces.ICatalogVisibilityService>(),
                new Autheris.Application.Catalog.Interfaces.CatalogCaller(user, Autheris.Application.Catalog.Interfaces.CatalogChannel.Rest),
                accessFacts,
                WebSqlEndpoints.BuildDatasetFactsContext(httpContext.RequestServices),
                ct);
            WebSqlResultJson.WriteDatasetFacts(writer, tables, truncated);
        }

        if (Autheris.Application.Products.StaleReads.AsOf is { } staleAsOf)
        {
            writer.WriteString(Autheris.Application.Products.StaleReads.FieldName, Autheris.Application.Products.StaleReads.Format(staleAsOf));
        }

        WebSqlResultJson.WriteIndexHints(writer, indexHints);
        if (semanticMetadata is { } semMeta)
        {
            WebSqlEndpoints.WriteSemanticMetadata(writer, semMeta);
        }

        writer.WriteEndObject();
        if (truncated && !httpContext.Response.HasStarted)
        {
            httpContext.Response.Headers["X-Autheris-Truncated"] = "true";
        }

        await writer.FlushAsync(ct);
        if (idempotencyBuffer != null && idempotencyLease != null)
        {
            string capturedBody = Encoding.UTF8.GetString(idempotencyBuffer.GetBuffer(), 0, (int)idempotencyBuffer.Length);
            await idempotencyLease.SaveOutcomeAsync(
                httpContext.Response.StatusCode,
                httpContext.Response.ContentType ?? "application/json; charset=utf-8",
                capturedBody,
                CancellationToken.None);
            idempotencyBuffer.Position = 0;
            await idempotencyBuffer.CopyToAsync(httpContext.Response.Body, ct);
        }

        await httpContext.Response.Body.FlushAsync(ct);
    }

    private static async Task<(Utf8JsonWriter Writer, int RowCount, bool Truncated)> WriteJsonResultAsync(
        HttpContext httpContext,
        Stream targetStream,
        System.Data.Common.DbDataReader reader,
        GovernedResultInfo info,
        bool formatArrays,
        GlobalInFlightByteBudget.InFlightByteReservation? inFlight,
        bool releaseOnFlush,
        CancellationToken token)
    {
        httpContext.Response.StatusCode = StatusCodes.Status200OK;
        httpContext.Response.ContentType = "application/json; charset=utf-8";

        var w = new Utf8JsonWriter(targetStream);
        w.WriteStartObject();

        int fieldCount = reader.FieldCount;
        var columnNames = SqlResultColumns.UniqueNames(reader);
        w.WriteStartArray("columns");
        for (int i = 0; i < fieldCount; i++)
        {
            bool masked = i < info.MaskedColumns.Length && info.MaskedColumns[i];
            WebSqlResultJson.WriteColumn(w, columnNames[i], info.Columns[i], masked);
        }

        w.WriteEndArray();
        w.WriteStartArray("rows");

        int rowCount = 0;
        while (await reader.ReadAsync(token))
        {
            rowCount++;
            if (formatArrays)
            {
                w.WriteStartArray();
                for (int i = 0; i < fieldCount; i++)
                    WebSqlValueWriter.Write(w, ReadCharged(reader, i, inFlight));
                w.WriteEndArray();
            }
            else
            {
                w.WriteStartObject();
                for (int i = 0; i < fieldCount; i++)
                {
                    w.WritePropertyName(columnNames[i]);
                    WebSqlValueWriter.Write(w, ReadCharged(reader, i, inFlight));
                }

                w.WriteEndObject();
            }

            if (rowCount % 250 == 0)
            {
                await w.FlushAsync(token);
                if (releaseOnFlush)
                {
                    inFlight?.ReleaseAll();
                }
            }
        }

        w.WriteEndArray();
        return (w, rowCount, reader is IRowLimitProbe { HasMoreRows: true });
    }

    /// <summary>Reads one value against the streaming per-value limit and charges it to the request's in-flight reservation.</summary>
    private static object? ReadCharged(
        System.Data.Common.DbDataReader reader,
        int ordinal,
        GlobalInFlightByteBudget.InFlightByteReservation? inFlight)
    {
        var value = ResultByteBudget.StreamingValueDefault.ReadBoundedValue(reader, ordinal);
        inFlight?.ChargeValue(value);
        return value;
    }
}
