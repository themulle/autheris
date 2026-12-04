namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Application.Common;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Materialization;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public static partial class WebSqlEndpoints
{
    private static async Task HandleWebSqlMaterializeRequest(
        HttpContext httpContext,
        IWebSqlMaterializationService materializationService,
        IOptions<GatewayOptions> gatewayOptions,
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

        var (rawBody, bodyError) = await EndpointSecurity.TryReadBodyAsync(
            httpContext.Request, 2 * 1024 * 1024, "Request body exceeds maximum size limit (2 MB).", ct).ConfigureAwait(false);
        if (bodyError != null)
        {
            await bodyError.ExecuteAsync(httpContext).ConfigureAwait(false);
            return;
        }

        WebSqlRequestDto? bodyDto;
        try
        {
            bodyDto = JsonSerializer.Deserialize<WebSqlRequestDto>(rawBody!, JsonOptions);
        }
        catch (JsonException ex)
        {
            logger.Warning(ex, "WebSQL materialize request body is not valid JSON. TraceId={TraceId}", httpContext.TraceIdentifier);
            await WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.InvalidJson, InvalidRequestBodyMessage, ct);
            return;
        }

        if (string.IsNullOrWhiteSpace(bodyDto?.Sql))
        {
            await WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.MissingRequiredField, MissingSqlMessage, ct);
            return;
        }

        if (HasCaseOnlyDuplicateParameterNames(bodyDto.Parameters))
        {
            await WriteRequestValidationErrorAsync(httpContext, ApiErrorCodes.BadRequest, DuplicateParameterNameMessage, ct);
            return;
        }

        var user = httpContext.User;
        var securityContext = EndpointSecurity.GetSecurityContext(httpContext);
        var tenantId = securityContext?.TenantId ?? EndpointSecurity.GetRequestTenant(httpContext);

        await ExecuteMaterializeCoreAsync(
            httpContext,
            materializationService,
            bodyDto.Sql,
            bodyDto.Parameters,
            bodyDto.DataSource,
            transport,
            user,
            tenantId,
            logger,
            ct).ConfigureAwait(false);
    }

    private static async Task HandleWebSqlMaterializationStatusRequest(
        string handle,
        HttpContext httpContext,
        IWebSqlMaterializationService materializationService,
        ILoggerFactory loggerFactory)
    {
        var logger = loggerFactory.CreateLogger("Autheris.Api.WebSql");
        var ct = httpContext.RequestAborted;
        httpContext.Response.Headers.CacheControl = "no-store";

        var user = httpContext.User;
        var securityContext = EndpointSecurity.GetSecurityContext(httpContext);
        var tenantId = securityContext?.TenantId ?? EndpointSecurity.GetRequestTenant(httpContext);

        try
        {
            var status = await materializationService.GetStatusAsync(handle, user, tenantId, ct).ConfigureAwait(false);
            httpContext.Response.StatusCode = StatusCodes.Status200OK;
            httpContext.Response.ContentType = "application/json; charset=utf-8";
            await using var writer = new Utf8JsonWriter(httpContext.Response.Body);
            writer.WriteStartObject();
            writer.WriteString("expiresAt", status.ExpiresAt.ToUniversalTime().ToString("O"));
            writer.WriteNumber("rowCount", status.RowCount);
            writer.WriteBoolean("truncated", status.Truncated);
            writer.WriteString("nodeId", status.NodeId);
            writer.WriteEndObject();
            await writer.FlushAsync(ct).ConfigureAwait(false);
        }
        catch (WebSqlMaterializationExpiredException ex)
        {
            await WriteMaterializationExpiredAsync(httpContext, ex, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await WriteWebSqlErrorAsync(httpContext, ex, logger, ct).ConfigureAwait(false);
        }
    }

    private static async Task ExecuteMaterializeCoreAsync(
        HttpContext httpContext,
        IWebSqlMaterializationService? materializationService,
        string sql,
        Dictionary<string, object?>? parameters,
        string? dataSource,
        string transport,
        System.Security.Claims.ClaimsPrincipal user,
        TenantId tenantId,
        ILogger logger,
        CancellationToken ct)
    {
        httpContext.Response.Headers.CacheControl = "no-store";
        if (materializationService is null)
        {
            await WriteWebSqlErrorAsync(httpContext, new WebSqlPolicyException("Result materialization is not enabled."), logger, ct).ConfigureAwait(false);
            return;
        }

        try
        {
            var stepUpContext = httpContext.RequestServices?.GetService<Autheris.Application.Security.IHitLStepUpTicketContext>();
            stepUpContext?.BindOperationIfUnbound("http:sql", sql);
            var req = new GovernedSqlQueryRequest(
                Sql: sql,
                Parameters: parameters,
                DataSourceName: dataSource,
                Transport: transport,
                ReadOnlyRequired: true)
            {
                StepUpTicketId = stepUpContext?.SuppliedTicketId
            };
            var created = await materializationService.MaterializeAsync(req, user, tenantId, ct).ConfigureAwait(false);

            httpContext.Response.StatusCode = StatusCodes.Status200OK;
            httpContext.Response.ContentType = "application/json; charset=utf-8";
            await using var writer = new Utf8JsonWriter(httpContext.Response.Body);
            writer.WriteStartObject();
            writer.WriteString("handle", created.Handle);
            writer.WriteString("expiresAt", created.ExpiresAt.ToUniversalTime().ToString("O"));
            writer.WriteNumber("rowCount", created.RowCount);
            writer.WriteBoolean("truncated", created.Truncated);
            writer.WriteString("nodeId", created.NodeId);
            writer.WriteStartArray("columns");
            foreach (var col in created.Columns)
            {
                writer.WriteStartObject();
                writer.WriteString("name", col.Name);
                writer.WriteString("type", col.DataType);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
            await writer.FlushAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await WriteWebSqlErrorAsync(httpContext, ex, logger, ct).ConfigureAwait(false);
        }
    }

    private static async Task ExecuteMaterializedFollowUpAsync(
        HttpContext httpContext,
        IWebSqlMaterializationService? materializationService,
        string rewrittenSql,
        string handle,
        int? pageSize,
        bool formatArrays,
        System.Security.Claims.ClaimsPrincipal user,
        TenantId tenantId,
        ILogger logger,
        CancellationToken ct)
    {
        httpContext.Response.Headers.CacheControl = "no-store";
        if (materializationService is null)
        {
            await WriteMaterializationExpiredAsync(
                httpContext,
                new WebSqlMaterializationExpiredException(WebSqlMaterializationExpiredReasons.Unavailable),
                ct).ConfigureAwait(false);
            return;
        }

        try
        {
            var result = await materializationService.ExecuteFollowUpAsync(
                rewrittenSql, handle, user, tenantId, pageSize, ct).ConfigureAwait(false);

            httpContext.Response.StatusCode = StatusCodes.Status200OK;
            httpContext.Response.ContentType = "application/json; charset=utf-8";
            await using var writer = new Utf8JsonWriter(httpContext.Response.Body);
            writer.WriteStartObject();
            writer.WriteStartArray("columns");
            foreach (var col in result.Columns)
            {
                writer.WriteStartObject();
                writer.WriteString("name", col);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteStartArray("rows");
            foreach (var row in result.Rows)
            {
                if (formatArrays)
                {
                    writer.WriteStartArray();
                    foreach (var cell in row)
                    {
                        WriteMaterializedJsonValue(writer, cell);
                    }

                    writer.WriteEndArray();
                }
                else
                {
                    writer.WriteStartObject();
                    for (int i = 0; i < result.Columns.Count && i < row.Count; i++)
                    {
                        writer.WritePropertyName(result.Columns[i]);
                        WriteMaterializedJsonValue(writer, row[i]);
                    }

                    writer.WriteEndObject();
                }
            }

            writer.WriteEndArray();
            writer.WriteNumber("rowCount", result.Rows.Count);
            writer.WriteString("servedFrom", "materialization");
            writer.WriteString("expiresAt", result.ExpiresAt.ToUniversalTime().ToString("O"));
            writer.WriteEndObject();
            await writer.FlushAsync(ct).ConfigureAwait(false);
        }
        catch (WebSqlMaterializationExpiredException ex)
        {
            await WriteMaterializationExpiredAsync(httpContext, ex, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await WriteWebSqlErrorAsync(httpContext, ex, logger, ct).ConfigureAwait(false);
        }
    }

    internal static async Task WriteMaterializationExpiredAsync(
        HttpContext httpContext,
        WebSqlMaterializationExpiredException ex,
        CancellationToken ct)
    {
        httpContext.Response.Headers.CacheControl = "no-store";
        httpContext.Response.StatusCode = StatusCodes.Status410Gone;
        httpContext.Response.ContentType = "application/problem+json; charset=utf-8";
        await using var writer = new Utf8JsonWriter(httpContext.Response.Body);
        writer.WriteStartObject();
        writer.WriteNumber("status", StatusCodes.Status410Gone);
        writer.WriteString("code", WebSqlMaterializationExpiredException.ErrorCode);
        writer.WriteString("reason", ex.Reason);
        writer.WriteString("title", WebSqlMaterializationExpiredException.FixedMessage);
        writer.WriteEndObject();
        await writer.FlushAsync(ct).ConfigureAwait(false);
    }

    private static void WriteMaterializedJsonValue(Utf8JsonWriter writer, object? value)
    {
        switch (value)
        {
            case null or DBNull:
                writer.WriteNullValue();
                break;
            case bool b:
                writer.WriteBooleanValue(b);
                break;
            case int i:
                writer.WriteNumberValue(i);
                break;
            case long l:
                writer.WriteNumberValue(l);
                break;
            case double d when double.IsFinite(d):
                writer.WriteNumberValue(d);
                break;
            case float f when float.IsFinite(f):
                writer.WriteNumberValue(f);
                break;
            case decimal m:
                writer.WriteNumberValue(m);
                break;
            case System.Numerics.BigInteger bi:
                if (bi >= long.MinValue && bi <= long.MaxValue)
                {
                    writer.WriteNumberValue((long)bi);
                }
                else
                {
                    writer.WriteStringValue(bi.ToString(System.Globalization.CultureInfo.InvariantCulture));
                }

                break;
            case DateTime dt:
                writer.WriteStringValue(dt.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
                break;
            case DateTimeOffset dto:
                writer.WriteStringValue(dto.ToUniversalTime().ToString("O", System.Globalization.CultureInfo.InvariantCulture));
                break;
            default:
                writer.WriteStringValue(Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture));
                break;
        }
    }
}
