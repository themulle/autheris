namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Data.Common;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;

/// <summary>
/// F-SQL-02: REST surface for governed stored procedures (phase 1: read-only). Responses are never cacheable.
/// </summary>
public static class ProcedureEndpointRoutes
{
    private const int MaxBodyBytes = 256 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = Autheris.Api.Serialization.ApiJson.Apply(new() { PropertyNameCaseInsensitive = true });

    public static IEndpointRouteBuilder MapProcedureEndpoints(this IEndpointRouteBuilder app, GatewayOptions? gatewayOptions = null)
    {
        if (gatewayOptions?.SqlEndpoints.Procedures.Enabled != true)
        {
            return app;
        }

        var group = app.MapGroup("/api/v1/procedures").WithIngressTransport(DataSourceTransportFlags.Rest);

        group.MapGet("/", HandleList).WithName("ListProcedureEndpoints").RequireAuthorization().WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapGet("/openapi.json",
                (HttpContext http, IProcedureCatalog catalog,
                    Microsoft.Extensions.Options.IOptions<GatewayOptions> options) =>
                    HandleOpenApi(http, catalog, options))
            .WithName("GetProcedureEndpointsOpenApiSpec")
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapGet("/{name}", HandleGet).WithName("ExecuteProcedureGet").WithCallerNamedQueryParameters("Procedure arguments are query keys.").RequireAuthorization().WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);
        group.MapPost("/{name}", HandlePost).WithName("ExecuteProcedurePost").WithReadOnlyTokenAccess(HttpMethods.Post, strictRawPath: true).RequireAuthorization().WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);
        return app;
    }

    internal static async Task<IResult> HandleList(
        HttpContext http,
        IProcedureCatalog catalog,
        [Microsoft.AspNetCore.Mvc.FromServices] IProcedureRegistry? registry = null)
    {
        // Only active procedures the caller may see (identity, role gate and consent on every table).
        var items = new List<object>();
        foreach (var r in await catalog.ListVisibleAsync(http.User, http.RequestAborted).ConfigureAwait(false))
        {
            items.Add(new
            {
                name = r.Definition.Name,
                summary = r.Definition.Summary,
                mode = r.Definition.Mode.ToString().ToLowerInvariant(),
                parameters = Parameters(r.Definition)
            });
        }

        // Administrators also see every declaration that is not active, with the reason it is pending or disabled.
        if (registry is not null && GatewayPolicies.HasAnyRequestRole(http, GatewayPolicies.AdminOnlyRoles))
        {
            foreach (var r in registry.GetForTenant()
                         .Where(static r => r.State != ProcedureState.Active)
                         .OrderBy(static r => r.Definition.Name, StringComparer.Ordinal))
            {
                items.Add(new
                {
                    name = r.Definition.Name,
                    summary = r.Definition.Summary,
                    mode = r.Definition.Mode.ToString().ToLowerInvariant(),
                    parameters = Parameters(r.Definition),
                    state = r.State == ProcedureState.Pending ? "PENDING" : "DISABLED",
                    reasonCode = r.ReasonCode,
                    reasonDetail = r.ReasonDetail
                });
            }
        }

        return Results.Ok(items);
    }

    private static List<object> Parameters(ProcedureDefinition definition) =>
        [.. definition.Parameters.Select(static p => (object)new { name = p.Name, type = p.SqlType, required = p.IsRequired, description = p.Description })];

    internal static async Task<IResult> HandleOpenApi(
        HttpContext http,
        IProcedureCatalog catalog,
        Microsoft.Extensions.Options.IOptions<GatewayOptions>? options = null)
    {
        int maxRows = options?.Value.SqlEndpoints.Procedures.MaxRows ?? new ProcedureEndpointsOptions().MaxRows;

        // Open-schema documentation mode no longer documents procedures for anonymous callers (OQ-12): visibility needs identity.
        var paths = new Dictionary<string, object>();
        var anonymous = http.User.Identity?.IsAuthenticated != true;
        IReadOnlyList<RegisteredProcedure> visible = anonymous ? [] : await catalog.ListVisibleAsync(http.User, http.RequestAborted).ConfigureAwait(false);
        foreach (var reg in visible)
        {
            var def = reg.Definition;
            var queryParams = def.Parameters.Select(p => new Dictionary<string, object?>
            {
                ["name"] = p.Name,
                ["in"] = "query",
                ["required"] = p.IsRequired,
                ["description"] = p.Description ?? $"SQL type {p.SqlType}",
                ["schema"] = SchemaFor(p)
            }).ToList();

            // the reserved row-limit input; the maximum is the effective MaxRows (no scan-cap value is published).
            queryParams.Add(new Dictionary<string, object?>
            {
                ["name"] = "limit",
                ["in"] = "query",
                ["required"] = false,
                ["description"] = "Maximum number of rows to return (clamped to the configured maximum).",
                ["schema"] = new Dictionary<string, object> { ["type"] = "integer", ["minimum"] = 1, ["maximum"] = maxRows }
            });

            var columns = reg.Validation?.ResultColumns ?? [];
            var properties = columns
                .Where(c => def.ResultTable != null || def.ClearedResultColumns.Contains(c, StringComparer.OrdinalIgnoreCase))
                .ToDictionary(c => c, c =>
                {
                    var column = new Dictionary<string, object> { ["description"] = "Governed column (may be masked or removed per consent)" };
                    if (def.DeclaredOutputTypes.TryGetValue(c, out var sqlType))
                    {
                        foreach (var (key, value) in SchemaForSqlType(sqlType))
                        {
                            column[key] = value;
                        }
                    }

                    return (object)column;
                });

            var operation = new Dictionary<string, object>
            {
                ["summary"] = def.Summary,
                ["operationId"] = "procedure_" + def.Name,
                ["x-autheris-mode"] = def.Mode.ToString().ToLowerInvariant(),
                ["parameters"] = queryParams,
                ["responses"] = new Dictionary<string, object>
                {
                    ["200"] = new Dictionary<string, object>
                    {
                        ["description"] = "Governed result set (first result set only)",
                        ["content"] = new Dictionary<string, object>
                        {
                            ["application/json"] = new Dictionary<string, object>
                            {
                                ["schema"] = new Dictionary<string, object>
                                {
                                    ["type"] = "object",
                                    ["properties"] = new Dictionary<string, object>
                                    {
                                        ["columns"] = new Dictionary<string, object> { ["type"] = "array", ["items"] = new Dictionary<string, object> { ["type"] = "string" } },
                                        ["rows"] = new Dictionary<string, object>
                                        {
                                            ["type"] = "array",
                                            ["items"] = new Dictionary<string, object> { ["type"] = "object", ["properties"] = properties }
                                        },
                                        ["rowCount"] = new Dictionary<string, object> { ["type"] = "integer" },
                                        ["truncated"] = new Dictionary<string, object> { ["type"] = "boolean" }
                                    }
                                }
                            }
                        }
                    },
                    ["404"] = new Dictionary<string, object> { ["description"] = "Procedure not found or not visible to the caller" },
                    ["422"] = new Dictionary<string, object> { ["description"] = "Business error raised by the procedure" },
                    ["429"] = new Dictionary<string, object> { ["description"] = "Too many concurrent requests" },
                    ["503"] = new Dictionary<string, object> { ["description"] = "Endpoint disabled (validation failed)" }
                }
            };

            paths["/api/v1/procedures/" + def.Name] = new Dictionary<string, object> { ["get"] = operation };
        }

        return Results.Ok(new Dictionary<string, object>
        {
            ["openapi"] = "3.0.3",
            ["info"] = new Dictionary<string, object>
            {
                ["title"] = "Autheris Governed Stored Procedures",
                ["version"] = "1.0.0"
            },
            ["paths"] = paths
        });
    }

    /// <summary>JSON schema fragment for a declared result column type (documentation only).</summary>
    private static Dictionary<string, object> SchemaForSqlType(string sqlType)
    {
        string baseType = sqlType.Contains('(', StringComparison.Ordinal) ? sqlType[..sqlType.IndexOf('(', StringComparison.Ordinal)] : sqlType;
        var schema = new Dictionary<string, object> { ["x-sql-type"] = sqlType };
        switch (baseType)
        {
            case "int" or "bigint" or "smallint" or "tinyint":
                schema["type"] = "integer";
                break;
            case "decimal" or "numeric" or "float" or "real" or "money" or "smallmoney":
                schema["type"] = "number";
                break;
            case "bit":
                schema["type"] = "boolean";
                break;
            case "date":
                schema["type"] = "string";
                schema["format"] = "date";
                break;
            case "datetime" or "datetime2" or "smalldatetime" or "datetimeoffset":
                schema["type"] = "string";
                schema["format"] = "date-time";
                break;
            case "uniqueidentifier":
                schema["type"] = "string";
                schema["format"] = "uuid";
                break;
            default:
                schema["type"] = "string";
                break;
        }

        return schema;
    }

    private static Dictionary<string, object> SchemaFor(ProcedureParameter p)
    {
        var schema = new Dictionary<string, object>();
        if (p.ClrType == typeof(int) || p.ClrType == typeof(long) || p.ClrType == typeof(short) || p.ClrType == typeof(byte))
        {
            schema["type"] = "integer";
        }
        else if (p.ClrType == typeof(decimal) || p.ClrType == typeof(double) || p.ClrType == typeof(float))
        {
            schema["type"] = "number";
        }
        else if (p.ClrType == typeof(bool))
        {
            schema["type"] = "boolean";
        }
        else
        {
            schema["type"] = "string";
            if (p.ClrType == typeof(DateTime) || p.ClrType == typeof(DateTimeOffset))
            {
                schema["format"] = "date-time";
            }
            else if (p.ClrType == typeof(Guid))
            {
                schema["format"] = "uuid";
            }
            else if (p.MaxLength.HasValue)
            {
                schema["maxLength"] = p.MaxLength.Value;
            }
        }

        return schema;
    }

    internal static async Task HandleGet(string name, HttpContext http, IProcedureExecutionService service, ILoggerFactory loggerFactory)
    {
        var inputs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in http.Request.Query)
        {
            inputs[k] = v.ToString();
        }

        await ExecuteAsync(name, inputs, http, service, loggerFactory).ConfigureAwait(false);
    }

    internal static async Task HandlePost(string name, HttpContext http, IProcedureExecutionService service, ILoggerFactory loggerFactory)
    {
        var ct = http.RequestAborted;
        if (http.Request.ContentLength > MaxBodyBytes)
        {
            await ApiProblems.WriteAsync(http, StatusCodes.Status413PayloadTooLarge, ApiErrorCodes.PayloadTooLarge, "Request body too large.", ct).ConfigureAwait(false);
            return;
        }

        Dictionary<string, object?>? inputs = null;
        try
        {
            using var reader = new StreamReader(http.Request.Body);
            string body = await ReadLimitedAsync(reader, ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(body))
            {
                inputs = JsonSerializer.Deserialize<Dictionary<string, object?>>(body, JsonOptions);
            }
        }
        catch (JsonException)
        {
            await ApiProblems.WriteAsync(http, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidJson, "Invalid JSON body.", ct).ConfigureAwait(false);
            return;
        }
        catch (InvalidDataException)
        {
            await ApiProblems.WriteAsync(http, StatusCodes.Status413PayloadTooLarge, ApiErrorCodes.PayloadTooLarge, "Request body too large.", ct).ConfigureAwait(false);
            return;
        }

        // POST is the one wired REST method for write procedures; GET never runs one.
        using var scope = ProcedureCallScope.Enter(ProcedureCallTransport.Rest);
        await ExecuteAsync(name, inputs, http, service, loggerFactory).ConfigureAwait(false);
    }

    private static async Task<string> ReadLimitedAsync(StreamReader reader, CancellationToken ct)
    {
        var buffer = new char[4096];
        var sb = new System.Text.StringBuilder();
        int read;
        while ((read = await reader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false)) > 0)
        {
            sb.Append(buffer, 0, read);
            if (sb.Length > MaxBodyBytes)
            {
                throw new InvalidDataException("Body too large.");
            }
        }

        return sb.ToString();
    }

    internal static async Task ExecuteAsync(
        string name,
        IReadOnlyDictionary<string, object?>? inputs,
        HttpContext http,
        IProcedureExecutionService service,
        ILoggerFactory loggerFactory)
    {
        var logger = loggerFactory.CreateLogger("Autheris.Api.ProcedureEndpoints");
        var ct = http.RequestAborted;
        http.Response.Headers.CacheControl = "no-store";

        try
        {
            var result = await service.ExecuteAsync(name, inputs, http.User, ct).ConfigureAwait(false);

            if (result.Truncated)
            {
                http.Response.Headers["X-Autheris-Truncated"] = "true";
            }

            http.Response.StatusCode = StatusCodes.Status200OK;
            await http.Response.WriteAsJsonAsync(
                new { columns = result.Columns, rows = result.Rows, rowCount = result.RowCount, truncated = result.Truncated },
                ct).ConfigureAwait(false);
        }
        catch (KeyNotFoundException)
        {
            // unknown and not-permitted procedures answer the same fixed bytes (NL-SC-22/28).
            await ApiProblems.Indistinguishable(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "Procedure endpoint not found.").ExecuteAsync(http).ConfigureAwait(false);
        }
        catch (ProcedureUnavailableException)
        {
            await ApiProblems.Indistinguishable(StatusCodes.Status503ServiceUnavailable, ApiErrorCodes.ServiceUnavailable, "Procedure endpoint is currently unavailable.").ExecuteAsync(http).ConfigureAwait(false);
        }
        catch (HitLStepUpRequiredException ex)
        {
            await ApiProblems.WriteAsync(
                http,
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.StepUpRequired,
                HitLStepUpRequiredException.FixedMessage,
                ct,
                new Dictionary<string, object?> { ["ticketId"] = ex.TicketId }).ConfigureAwait(false);
        }
        catch (GatewayForbiddenException)
        {
            await ApiProblems.WriteAsync(http, StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied, "Access denied.", ct).ConfigureAwait(false);
        }
        catch (TransportNotAllowedException)
        {
            await ApiProblems.WriteAsync(http, StatusCodes.Status403Forbidden, ApiErrorCodes.TransportNotAllowed, "Access to the data source is not allowed over this transport.", ct).ConfigureAwait(false);
        }
        catch (GatewayThrottledException ex)
        {
            await ApiProblems.WriteTooManyRequests(http, ApiErrorCodes.TooManyRequests, "Too many concurrent requests. Retry later.", ex.RetryAfterSeconds, ct).ConfigureAwait(false);
        }
        catch (ScopeConcurrencyExceededException ex)
        {
            await ApiProblems.WriteTooManyRequests(http, ApiErrorCodes.ScopeConcurrencyExceeded, "Too many concurrent queries are active for this client scope. Retry later.", ex.RetryAfterSeconds, ct).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // The scope's MaxQueryDurationSeconds cancelled the call.
            await ApiProblems.WriteAsync(http, StatusCodes.Status504GatewayTimeout, ApiErrorCodes.GatewayTimeout, "The query exceeded the execution time limit.", ct).ConfigureAwait(false);
        }
        catch (ArgumentException ex)
        {
            // The text may echo caller-supplied input names or values: log it, return a fixed problem body.
            logger.LogWarning("Invalid procedure arguments ({ExceptionType}).", ex.GetType().Name);
            await ApiProblems.WriteAsync(http, StatusCodes.Status400BadRequest, ApiErrorCodes.ProcedureArgumentInvalid, "The procedure arguments are invalid.", ct).ConfigureAwait(false);
        }
        catch (ProcedureBusinessException ex)
        {
            // Fixed or operator-declared text only; number, SQLSTATE and the database text never reach the response.
            // NL-SC-30: the operator text is control-stripped and length-capped; an operator code outside the governed set falls back to PROCEDURE_REJECTED.
            var rejectedCode = ex.MappedCode is { } mapped && mapped.StartsWith("PROCEDURE_", StringComparison.Ordinal) && ApiErrorCodes.IsGoverned(mapped)
                ? mapped
                : ApiErrorCodes.ProcedureRejected;
            await ApiProblems.WriteAsync(http, StatusCodes.Status422UnprocessableEntity, rejectedCode,
                ApiProblems.SanitizeOperatorText(ex.MappedMessage, ProcedureBusinessException.FixedMessage), ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // client disconnected
        }
        catch (DbException ex)
        {
            // Driver text may contain data values: log the type only.
            logger.LogError("Database failure executing a procedure endpoint ({ExceptionType}).", ex.GetType().Name);
            await ApiProblems.WriteAsync(http, StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError, "An internal error occurred.", ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Neither the (caller supplied) name nor any parameter value is logged.
            // exception type only; the message and inner exceptions may carry values.
            logger.LogError("Unexpected error executing a procedure endpoint ({ExceptionType}).", ex.GetType().Name);
            await ApiProblems.WriteAsync(http, StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError, "An internal error occurred.", ct).ConfigureAwait(false);
        }
    }
}
