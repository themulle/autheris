namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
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
        "Procedure CALL statements cannot be combined with 'view', 'materialize', 'page', 'next' or 'wait_timeout'.";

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
        if (hasView || bodyDto?.Materialize == true || bodyDto?.Page != null || bodyDto?.Next != null || hasWaitTimeout)
        {
            await WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, CallUnsupportedOptionMessage, ct).ConfigureAwait(false);
            return;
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

        try
        {
            GovernedProcedureResult result;
            using (ProcedureCallScope.Enter(ProcedureCallTransport.WebSql))
            {
                result = await procedureService.ExecuteAsync(parsed.ProcedureName, boundInputs, user, tenantId, ct).ConfigureAwait(false);
            }

            if (result.Truncated)
            {
                httpContext.Response.Headers["X-Autheris-Truncated"] = "true";
            }

            httpContext.Response.StatusCode = StatusCodes.Status200OK;
            httpContext.Response.ContentType = "application/json; charset=utf-8";

            await using var writer = new Utf8JsonWriter(httpContext.Response.Body);
            WriteProcedureWebSqlEnvelope(writer, result, visible?.Definition, formatArrays);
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
        ProcedureDefinition? definition,
        bool formatArrays)
    {
        writer.WriteStartObject();

        writer.WriteStartArray("columns");
        for (int i = 0; i < result.Columns.Count; i++)
        {
            string colName = result.Columns[i];
            string? sqlType = null;
            definition?.DeclaredOutputTypes.TryGetValue(colName, out sqlType);
            var columnDesc = new SqlResultColumn(colName, ClrType: null, DataTypeName: sqlType);
            WebSqlResultJson.WriteColumn(writer, colName, columnDesc, masked: false);
        }

        writer.WriteEndArray();

        writer.WriteStartArray("rows");
        foreach (var row in result.Rows)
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

        WebSqlResultJson.WritePaging(writer, result.RowCount, result.Truncated, page: null, next: null, pagingUnavailable: null);
        writer.WriteEndObject();
    }
}
