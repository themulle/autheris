namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public static partial class WebSqlEndpoints
{
    private const string CallUnsupportedOptionMessage =
        "Procedure CALL statements cannot be combined with 'view', 'materialize', 'page.offset', 'next' or 'wait_timeout'.";

    private static async Task HandleWebSqlProcedureCallAsync(
        HttpContext httpContext,
        string sql,
        Dictionary<string, object?>? parameters,
        WebSqlRequestDto? bodyDto,
        IOptions<GatewayOptions> gatewayOptions,
        ILogger logger,
        CancellationToken ct)
    {
        httpContext.Response.Headers.CacheControl = "no-store";

        bool hasView = bodyDto?.View is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) };
        bool hasWaitTimeout = httpContext.Request.Query.TryGetValue("wait_timeout", out var wt) && !string.IsNullOrWhiteSpace(wt);
        bool hasPageOffset = bodyDto?.Page?.Offset != null;
        if (hasView || bodyDto?.Materialize == true || hasPageOffset || bodyDto?.Next != null || hasWaitTimeout)
        {
            await WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, CallUnsupportedOptionMessage, ct).ConfigureAwait(false);
            return;
        }

        int? pageSize = null;
        if (bodyDto?.Page is { } pageReq)
        {
            var webSqlOptions = gatewayOptions.Value.WebSql ?? new WebSqlOptions();
            var maxAllowedRows = SqlRowLimit.For(webSqlOptions).MaxAllowedRows;
            if (pageReq.Size is null or < 1 || pageReq.Size > maxAllowedRows)
            {
                await WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, $"Page size must be between 1 and {maxAllowedRows}.", ct).ConfigureAwait(false);
                return;
            }

            pageSize = pageReq.Size.Value;
        }

        try
        {
            WebSqlProcedureCallParser.EnsureNoReservedParameterNames(parameters);
        }
        catch (WebSqlPolicyException ex)
        {
            await WriteWebSqlErrorAsync(httpContext, ex, logger, ct).ConfigureAwait(false);
            return;
        }

        if (!WebSqlProcedureCallParser.TryParse(sql, out var parsed, out var parseError) || parsed is null)
        {
            await WriteRequestValidationErrorAsync(
                httpContext,
                TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.SyntaxError,
                parseError ?? WebSqlProcedureCallParser.InvalidCallSyntaxMessage,
                ct).ConfigureAwait(false);
            return;
        }

        var procedureService = httpContext.RequestServices?.GetService<IProcedureExecutionService>();
        if (gatewayOptions.Value.SqlEndpoints.Procedures.Enabled != true || procedureService is null)
        {
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status403Forbidden,
                TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.PolicyDenied,
                GenericForbiddenMessage,
                ct).ConfigureAwait(false);
            return;
        }

        var user = httpContext.User;
        var securityContext = EndpointSecurity.GetSecurityContext(httpContext);
        var tenantId = securityContext?.TenantId ?? EndpointSecurity.GetRequestTenant(httpContext);

        // Visibility-only lookup (returns null for unknown, inactive or unauthorized procedures — zero existence oracle).
        RegisteredProcedure? visible = null;
        var catalog = httpContext.RequestServices?.GetService<IProcedureCatalog>();
        if (catalog is not null)
        {
            visible = await catalog.FindVisibleAsync(parsed.ProcedureName, user, tenantId, ct).ConfigureAwait(false);
        }

        if (!WebSqlProcedureCallParser.TryBindInputs(
                parsed,
                parameters,
                visible?.Definition,
                out var boundInputs,
                out var bindCode,
                out var bindError))
        {
            await WriteRequestValidationErrorAsync(
                httpContext,
                bindCode ?? ApiErrorCodes.ProcedureArgumentInvalid,
                bindError ?? WebSqlProcedureCallParser.InvalidArgumentMessage,
                ct).ConfigureAwait(false);
            return;
        }

        bool formatArrays = httpContext.Request.Query.TryGetValue("format", out var formatVal) &&
                            string.Equals(formatVal.ToString(), "arrays", StringComparison.OrdinalIgnoreCase);

        if (pageSize is { } requestedCap)
        {
            boundInputs ??= new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            boundInputs["limit"] = requestedCap;
        }

        try
        {
            GovernedProcedureResult result;
            using (ProcedureCallScope.Enter(ProcedureCallTransport.WebSql))
            {
                result = await procedureService.ExecuteAsync(parsed.ProcedureName, boundInputs, user, tenantId, ct).ConfigureAwait(false);
            }

            IReadOnlyList<IReadOnlyDictionary<string, object?>> rows = result.Rows;
            int rowCount = result.RowCount;
            bool truncated = result.Truncated;
            if (pageSize is { } cap && rows.Count > cap)
            {
                rows = rows.Take(cap).ToList();
                rowCount = cap;
                truncated = true;
            }

            GovernedSqlPageResponse? pageResponse = pageSize is { } size ? new GovernedSqlPageResponse(1, 0, size) : null;
            string? pagingUnavailable = pageSize.HasValue ? "procedure" : null;

            IReadOnlyList<SqlDatasetFact>? datasetFacts = null;
            if (bodyDto?.DatasetFacts == true)
            {
                datasetFacts = await SqlDatasetFacts.ResolveAsync(
                    httpContext.RequestServices?.GetService<ICatalogVisibilityService>(),
                    new CatalogCaller(user, tenantId, CatalogChannel.Rest),
                    result.DatasetFacts,
                    ct).ConfigureAwait(false);
            }

            if (truncated)
            {
                httpContext.Response.Headers["X-Autheris-Truncated"] = "true";
            }

            httpContext.Response.StatusCode = StatusCodes.Status200OK;
            httpContext.Response.ContentType = "application/json; charset=utf-8";

            await using var writer = new Utf8JsonWriter(httpContext.Response.Body);
            WriteProcedureWebSqlEnvelope(
                writer,
                result,
                rows,
                rowCount,
                truncated,
                pageResponse,
                pagingUnavailable,
                datasetFacts,
                visible?.Definition,
                formatArrays);
            await writer.FlushAsync(ct).ConfigureAwait(false);
        }
        catch (KeyNotFoundException)
        {
            await ApiProblems.Indistinguishable(
                StatusCodes.Status404NotFound,
                ApiErrorCodes.ResourceNotFound,
                "Procedure endpoint not found.").ExecuteAsync(httpContext).ConfigureAwait(false);
        }
        catch (ProcedureUnavailableException)
        {
            await ApiProblems.Indistinguishable(
                StatusCodes.Status503ServiceUnavailable,
                ApiErrorCodes.ServiceUnavailable,
                "Procedure endpoint is currently unavailable.").ExecuteAsync(httpContext).ConfigureAwait(false);
        }
        catch (HitLStepUpRequiredException ex)
        {
            await WriteWebSqlErrorAsync(httpContext, ex, logger, ct).ConfigureAwait(false);
        }
        catch (GatewayForbiddenException ex)
        {
            await WriteWebSqlErrorAsync(httpContext, ex, logger, ct).ConfigureAwait(false);
        }
        catch (TransportNotAllowedException)
        {
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.TransportNotAllowed,
                "Access to the data source is not allowed over this transport.",
                ct).ConfigureAwait(false);
        }
        catch (GatewayThrottledException ex)
        {
            await ApiProblems.WriteTooManyRequests(
                httpContext,
                ApiErrorCodes.TooManyRequests,
                "Too many concurrent requests. Retry later.",
                ex.RetryAfterSeconds,
                ct).ConfigureAwait(false);
        }
        catch (ArgumentException ex)
        {
            logger.LogWarning("Invalid WebSQL procedure CALL arguments ({ExceptionType}).", ex.GetType().Name);
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status400BadRequest,
                ApiErrorCodes.ProcedureArgumentInvalid,
                "The procedure arguments are invalid.",
                ct).ConfigureAwait(false);
        }
        catch (ProcedureBusinessException ex)
        {
            var rejectedCode = ex.MappedCode is { } mapped &&
                               mapped.StartsWith("PROCEDURE_", StringComparison.Ordinal) &&
                               ApiErrorCodes.IsGoverned(mapped)
                ? mapped
                : ApiErrorCodes.ProcedureRejected;
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status422UnprocessableEntity,
                rejectedCode,
                ApiProblems.SanitizeOperatorText(ex.MappedMessage, ProcedureBusinessException.FixedMessage),
                ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Client disconnected.
        }
        catch (DbException ex)
        {
            logger.LogError("Database failure executing WebSQL procedure CALL ({ExceptionType}).", ex.GetType().Name);
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status500InternalServerError,
                ApiErrorCodes.InternalError,
                GenericServerErrorMessage,
                ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger.LogError("Unexpected error executing WebSQL procedure CALL ({ExceptionType}).", ex.GetType().Name);
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status500InternalServerError,
                ApiErrorCodes.InternalError,
                GenericServerErrorMessage,
                ct).ConfigureAwait(false);
        }
    }

    private static void WriteProcedureWebSqlEnvelope(
        Utf8JsonWriter writer,
        GovernedProcedureResult result,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        int rowCount,
        bool truncated,
        GovernedSqlPageResponse? page,
        string? pagingUnavailable,
        IReadOnlyList<SqlDatasetFact>? datasetFacts,
        ProcedureDefinition? definition,
        bool formatArrays)
    {
        writer.WriteStartObject();

        writer.WriteStartArray("columns");
        for (int i = 0; i < result.Columns.Count; i++)
        {
            string colName = result.Columns[i];
            bool masked = result.MaskedColumns is { } maskedSet &&
                          (maskedSet.Contains(colName) || maskedSet.Contains(colName, StringComparer.OrdinalIgnoreCase));
            SqlResultColumn columnDesc;
            if (result.ColumnDescriptions is { } descriptions && i < descriptions.Count)
            {
                columnDesc = descriptions[i];
            }
            else
            {
                string? sqlType = null;
                definition?.DeclaredOutputTypes.TryGetValue(colName, out sqlType);
                columnDesc = new SqlResultColumn(colName, ClrType: null, DataTypeName: sqlType);
            }

            if (columnDesc.ClrType == null &&
                string.IsNullOrWhiteSpace(columnDesc.DataTypeName) &&
                definition?.DeclaredOutputTypes.TryGetValue(colName, out var fallbackSqlType) == true)
            {
                columnDesc = columnDesc with { DataTypeName = fallbackSqlType };
            }

            if (masked && columnDesc.ClrType == null)
            {
                Type? maskedClrType = FirstProcedureColumnValueType(rows, colName);
                if (maskedClrType != null)
                {
                    columnDesc = new SqlResultColumn(colName, maskedClrType, AllowDbNull: true);
                }
            }

            WebSqlResultJson.WriteColumn(writer, colName, columnDesc, masked);
        }

        writer.WriteEndArray();

        writer.WriteStartArray("rows");
        foreach (var row in rows)
        {
            if (formatArrays)
            {
                writer.WriteStartArray();
                for (int i = 0; i < result.Columns.Count; i++)
                {
                    row.TryGetValue(result.Columns[i], out var val);
                    WebSqlValueWriter.Write(writer, val);
                }

                writer.WriteEndArray();
            }
            else
            {
                writer.WriteStartObject();
                for (int i = 0; i < result.Columns.Count; i++)
                {
                    string colName = result.Columns[i];
                    writer.WritePropertyName(colName);
                    row.TryGetValue(colName, out var val);
                    WebSqlValueWriter.Write(writer, val);
                }

                writer.WriteEndObject();
            }
        }

        writer.WriteEndArray();

        WebSqlResultJson.WritePaging(writer, rowCount, truncated, page: page, next: null, pagingUnavailable: pagingUnavailable);

        if (datasetFacts is not null)
        {
            WriteDatasetFacts(writer, datasetFacts, truncated);
        }

        writer.WriteEndObject();
    }

    private static Type? FirstProcedureColumnValueType(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows, string colName)
    {
        foreach (var row in rows)
        {
            if (row.TryGetValue(colName, out var val) && val is not null and not DBNull)
            {
                return val.GetType();
            }
        }

        return null;
    }
}
