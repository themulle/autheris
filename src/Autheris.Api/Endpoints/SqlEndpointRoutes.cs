namespace Autheris.Api.Endpoints;

using Autheris.Domain.Options.DataSources;
using Autheris.Api.Errors;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Api.Serialization;
using Autheris.Application.Common;
using Autheris.Application.Common.Serialization;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Endpoints.Interfaces;
using Autheris.Application.Sql.Endpoints.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public static class SqlEndpointRoutes
{
    private static readonly JsonSerializerOptions JsonOptions = Autheris.Api.Serialization.ApiJson.Apply(new() { PropertyNameCaseInsensitive = true });

    public static IEndpointRouteBuilder MapSqlEndpoints(this IEndpointRouteBuilder app, GatewayOptions? gatewayOptions = null)
    {
        var group = app.MapGroup("/api/v1/queries").WithIngressTransport(DataSourceTransportFlags.Rest);

        group.MapGet("/", HandleListEndpoints)
             .WithName("ListSqlEndpoints")
             .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
             .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapPost("/", (RegisterSqlEndpointRequest? request, ISqlEndpointRegistry registry, HttpContext context) => HandleRegisterEndpoint(request, registry, context))
             .WithName("RegisterSqlEndpoint")
             .RequireAuthorization(GatewayPolicies.SqlEndpointRegister)
             .WithAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);

        group.MapGet("/openapi.json", HandleOpenApiSpec)
             .WithName("GetSqlEndpointsOpenApiSpec")
             .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
             .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapGet("/{name}", HandleGetEndpoint)
             .WithName("ExecuteSqlEndpointGet")
             .WithCallerNamedQueryParameters("Saved-query parameters are query keys.")
             .WithMetadata(new ParquetOutputSupportedMetadata())
             .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
             .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        group.MapPost("/{name}", HandlePostEndpoint)
             .WithName("ExecuteSqlEndpointPost")
             .WithMetadata(new ParquetOutputSupportedMetadata())
             .WithReadOnlyTokenAccess(HttpMethods.Post)
             .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
             .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        return app;
    }

    internal static async Task<IResult> HandleRegisterEndpoint(
        RegisterSqlEndpointRequest? request,
        ISqlEndpointRegistry registry,
        HttpContext context,
        Autheris.Application.Sql.Endpoints.Services.SqlEndpointLoader? loader = null)
    {
        if (context.User.IsReadOnly() || !IsListAdmin(context.User))
        {
            return Results.Forbid();
        }

        if (request == null || string.IsNullOrWhiteSpace(request.Name) || string.IsNullOrWhiteSpace(request.Sql))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Name and Sql are required.", context);
        }

        string trimmedName = request.Name.Trim();
        if (!IsValidEndpointName(trimmedName))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Invalid endpoint name. Must contain only alphanumeric characters, underscores, or hyphens and not exceed 128 characters.", context);
        }

        var endpointLoader = loader ?? context.RequestServices?.GetService<SqlEndpointLoader>();
        var logger = context.RequestServices?.GetService<ILoggerFactory>()?.CreateLogger("Autheris.Api.SqlEndpoints");
        Autheris.Domain.Model.SqlEndpointDefinition definition;

        if (!string.IsNullOrWhiteSpace(request.HttpMethod))
        {
            var preNormalizedMethod = request.HttpMethod.Trim().ToUpperInvariant();
            if (preNormalizedMethod is not ("GET" or "POST"))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Unsupported HTTP method. Only GET and POST are permitted.", context);
            }
        }

        if (request.TimeoutSeconds is <= 0)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "TimeoutSeconds must be a positive number of seconds.", context);
        }

        if (endpointLoader != null)
        {
            string contentToParse = request.Sql;
            if (!string.IsNullOrWhiteSpace(request.Summary) && !contentToParse.Contains("-- @summary", StringComparison.Ordinal))
            {
                contentToParse = $"-- @summary {request.Summary}\n" + contentToParse;
            }
            if (!string.IsNullOrWhiteSpace(request.DataSource) && !contentToParse.Contains("-- @datasource", StringComparison.Ordinal))
            {
                contentToParse = $"-- @datasource {request.DataSource}\n" + contentToParse;
            }

            try
            {
                definition = endpointLoader.ParseSqlContent(contentToParse, trimmedName, request.HttpMethod);
            }
            catch (ArgumentException)
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The SQL endpoint definition is invalid.", context);
            }
            catch (Exception ex) when (ex is FormatException or SecurityException or Antlr4.Runtime.RecognitionException or Antlr4.Runtime.Misc.ParseCanceledException)
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The SQL endpoint definition is invalid.", context);
            }

            if (!string.Equals(definition.Name, trimmedName, StringComparison.OrdinalIgnoreCase))
            {
                definition = definition with { Name = trimmedName };
            }

            if (request.TimeoutSeconds.HasValue)
            {
                definition = definition with { TimeoutSeconds = request.TimeoutSeconds };
            }
        }
        else
        {
            var statementClass = SqlStatementClassifier.ClassifyEndpointSql(request.Sql, logger);
            string resolvedMethod;
            try
            {
                resolvedMethod = SqlEndpointLoader.NormalizeAndValidateMethod(request.HttpMethod, statementClass);
            }
            catch (ArgumentException)
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The SQL endpoint HTTP method is invalid.", context);
            }

            definition = new Autheris.Domain.Model.SqlEndpointDefinition(
                trimmedName,
                request.Summary ?? string.Empty,
                request.Sql,
                request.DataSource,
                HttpMethod: resolvedMethod,
                TimeoutSeconds: request.TimeoutSeconds);
        }

        if (IsGetMethod(definition) && !IsSingleSelect(definition, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "An endpoint exposed through GET must be a single SELECT statement.", context);
        }

        bool overwrite = string.Equals(context.Request.Query["overwrite"], "true", StringComparison.OrdinalIgnoreCase) ||
                         request.Overwrite == true;

        if (!overwrite && registry.TryGet(trimmedName, out _))
        {
            return ApiProblems.Conflict(ApiErrorCodes.Conflict, "An endpoint with this name already exists. Use overwrite=true to replace it.", context);
        }

        var auditRepo = context.RequestServices!.GetRequiredService<Autheris.Application.Audit.IAuditWriter>();
        await auditRepo.RecordRequiredAsync(new Autheris.Domain.Model.AuditLogEntry
        {
            EventType = "SQL_ENDPOINT_REGISTERED",
            ActorSid = context.User.GetUserSid() ?? new Sid("S-1-5-21-UNKNOWN"),
            TargetTable = definition.Name,
            Decision = "ALLOW",
            TraceId = context.TraceIdentifier,
            DetailsJson = JsonSerializer.Serialize(new
            {
                name = definition.Name,
                dataSource = definition.DataSource,
                httpMethod = definition.HttpMethod,
                overwrite
            })
        }, context.RequestAborted).ConfigureAwait(false);

        // Registered after the required audit row: a registration never exists without it.
        registry.Register(definition);

        return Results.Created($"/api/v1/queries/{definition.Name}", (object)new
        {
            name = definition.Name,
            summary = definition.Summary,
            dataSource = definition.DataSource,
            registered = true
        });
    }

    private static bool IsValidEndpointName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 128)
        {
            return false;
        }

        if (string.Equals(name, "openapi.json", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (char c in name)
        {
            if (!char.IsLetterOrDigit(c) && c != '_' && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    private static IResult HandleListEndpoints(ISqlEndpointRegistry registry, HttpContext context)
    {
        var endpoints = registry.GetAll();
        if (IsListAdmin(context.User))
        {
            return Results.Ok(endpoints);
        }

        int maxListItems = Autheris.Application.Sql.ListParameters.ListParameterLimits.From(
            context.RequestServices?.GetService<IOptions<GatewayOptions>>()?.Value.WebSql ?? new WebSqlOptions()).ConfiguredMaxValues;
        return Results.Ok(ToPublicListing(endpoints, maxListItems));
    }

    // G3: RawSql, DataSource and ReferencedTables are internal schema details; only admins see them.
    internal static bool IsListAdmin(System.Security.Claims.ClaimsPrincipal? user)
        => Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(user);

    internal static IReadOnlyList<object> ToPublicListing(IEnumerable<Autheris.Domain.Model.SqlEndpointDefinition> endpoints, int maxListItems = 1000)
        => endpoints.Select(e => (object)new
        {
            name = e.Name,
            summary = e.Summary,
            parameters = e.Parameters.Select(p => new
            {
                name = p.Name,
                type = p.ClrType.Name,   // the element type of a list parameter
                isRequired = p.IsRequired,
                description = p.Description,
                isList = p.IsList,
                // 128 FR-128-7: the configured maximum is published; the dialect-clamped effective number reveals the backend and is not.
                maxItems = p.IsList ? (int?)maxListItems : null
            }).ToList()
        }).ToList();

    /// <summary>
    /// The OpenAPI document of the declared endpoints. It follows the visibility rule of the listing: the result columns (base-table
    /// column names) are internal schema details and appear only for a canonical cluster admin; every other caller sees the parameters
    /// only. Each path documents the methods the routes really serve: <c>post</c> for every endpoint (parameters in a JSON object body),
    /// <c>get</c> (query parameters) only for an endpoint declared <c>GET</c> whose statement is a single read.
    /// </summary>
    internal static IResult HandleOpenApiSpec(ISqlEndpointRegistry registry, HttpContext context, IOptions<GatewayOptions>? gatewayOptions = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        int maxListItems = Autheris.Application.Sql.ListParameters.ListParameterLimits.From(gatewayOptions?.Value.WebSql ?? new WebSqlOptions()).ConfiguredMaxValues;
        bool showColumns = IsListAdmin(context.User);
        var logger = context.RequestServices?.GetService<ILoggerFactory>()?.CreateLogger("Autheris.Api.SqlEndpoints");
        var endpoints = registry.GetAll();
        var paths = new Dictionary<string, object>();

        foreach (var ep in endpoints)
        {
            var queryParams = new List<object>();
            var bodyProperties = new Dictionary<string, object>();
            var bodyRequired = new List<string>();
            foreach (var p in ep.Parameters)
            {
                var schema = new Dictionary<string, object>
                {
                    ["type"] = GetJsonType(p.ClrType)
                };
                if (p.ClrType == typeof(DateTimeOffset) || p.ClrType == typeof(DateTime))
                {
                    schema["format"] = "date-time";
                }

                if (p.IsList)
                {
                    // 128 AC-128-7: an array of the element type, repeated query key (?ids=1&ids=2), the configured maximum.
                    schema = new Dictionary<string, object>
                    {
                        ["type"] = "array",
                        ["items"] = schema,
                        ["maxItems"] = maxListItems
                    };
                    if (p.DefaultValue != null)
                    {
                        schema["default"] = p.DefaultValue;
                    }
                }
                else if (p.DefaultValue != null)
                {
                    schema["default"] = p.DefaultValue;
                }

                var description = p.Description ?? $"Parameter {p.Name}";
                var parameter = new Dictionary<string, object?>
                {
                    ["name"] = p.Name,
                    ["in"] = "query",
                    ["required"] = p.IsRequired,
                    ["description"] = description,
                    ["schema"] = schema
                };
                if (p.IsList)
                {
                    parameter["style"] = "form";
                    parameter["explode"] = true;
                }

                queryParams.Add(parameter);
                bodyProperties[p.Name] = new Dictionary<string, object>(schema) { ["description"] = description };
                if (p.IsRequired)
                {
                    bodyRequired.Add(p.Name);
                }
            }

            var items = new Dictionary<string, object> { ["type"] = "object" };
            if (showColumns)
            {
                var properties = new Dictionary<string, object>();
                foreach (var proj in ep.Projections)
                {
                    properties[proj.ColumnName] = new Dictionary<string, object>
                    {
                        ["type"] = "string"
                    };
                }

                items["properties"] = properties;
            }

            var responses = new Dictionary<string, object>
            {
                ["200"] = new Dictionary<string, object>
                {
                    ["description"] = "Successful query response",
                    ["content"] = new Dictionary<string, object>
                    {
                        ["application/json"] = new Dictionary<string, object>
                        {
                            ["schema"] = new Dictionary<string, object>
                            {
                                ["type"] = "array",
                                ["items"] = items
                            }
                        }
                    }
                },
                ["400"] = new Dictionary<string, object> { ["description"] = "Invalid parameters" },
                ["403"] = new Dictionary<string, object> { ["description"] = "Access forbidden by ABAC policy" },
                ["404"] = new Dictionary<string, object> { ["description"] = "SQL query not found" }
            };
            var summary = ep.Summary;
            var operationDescription = !string.IsNullOrWhiteSpace(ep.Summary) ? ep.Summary : $"Executes declarative SQL query '{ep.Name}'";

            var bodySchema = new Dictionary<string, object> { ["type"] = "object", ["properties"] = bodyProperties };
            if (bodyRequired.Count > 0)
            {
                bodySchema["required"] = bodyRequired;
            }

            var pathItem = new Dictionary<string, object>();
            if (IsServedByGet(ep, logger))
            {
                pathItem["get"] = new Dictionary<string, object>
                {
                    ["summary"] = summary,
                    ["description"] = operationDescription,
                    ["operationId"] = ep.Name,
                    ["parameters"] = queryParams,
                    ["responses"] = responses
                };
            }

            pathItem["post"] = new Dictionary<string, object>
            {
                ["summary"] = summary,
                ["description"] = operationDescription,
                ["operationId"] = ep.Name + "_post",
                ["requestBody"] = new Dictionary<string, object>
                {
                    ["required"] = bodyRequired.Count > 0,
                    ["content"] = new Dictionary<string, object>
                    {
                        ["application/json"] = new Dictionary<string, object> { ["schema"] = bodySchema }
                    }
                },
                ["responses"] = responses
            };

            paths[$"/api/v1/queries/{ep.Name}"] = pathItem;
        }

        var openApiDoc = new Dictionary<string, object>
        {
            ["openapi"] = "3.0.1",
            ["info"] = new Dictionary<string, object>
            {
                ["title"] = "Autheris Declarative SQL Endpoints API",
                ["version"] = "v1",
                ["description"] = "Auto-generated OpenAPI / Swagger documentation from declarative SQL endpoints with AST-inferred parameter types and zero-trust governance."
            },
            ["paths"] = paths
        };

        return Results.Ok(openApiDoc);
    }

    private static string GetJsonType(Type clrType)
    {
        if (clrType == typeof(int) || clrType == typeof(long) || clrType == typeof(short)) return "integer";
        if (clrType == typeof(decimal) || clrType == typeof(double) || clrType == typeof(float)) return "number";
        if (clrType == typeof(bool)) return "boolean";
        return "string";
    }

    /// <summary>The rule of <see cref="HandleGetEndpoint"/>: declared <c>GET</c> and a single read statement; everything else answers 405 there.</summary>
    private static bool IsServedByGet(Autheris.Domain.Model.SqlEndpointDefinition definition, ILogger? logger) =>
        string.Equals(definition.HttpMethod?.Trim(), "GET", StringComparison.OrdinalIgnoreCase) &&
        SqlStatementClassifier.ClassifyEndpoint(definition, logger) == RequestStatementClass.Read;

    /// <summary>
    /// A definition may be served by GET only when its method is GET and the parsed statement is a single SELECT
    /// (the statement classifier of the WebSQL route; unparsable or multi-statement text is not safe).
    /// </summary>
    private static bool IsGetMethod(Autheris.Domain.Model.SqlEndpointDefinition definition) =>
        string.IsNullOrWhiteSpace(definition.HttpMethod) || string.Equals(definition.HttpMethod, "GET", StringComparison.OrdinalIgnoreCase);

    private static bool IsSingleSelect(Autheris.Domain.Model.SqlEndpointDefinition definition, ILogger logger) =>
        WebSqlEndpoints.ClassifyStatement(definition.RawSql, logger) == WebSqlEndpoints.RequestStatementClass.Read;

    internal static async Task HandleGetEndpoint(
        string name,
        HttpContext httpContext,
        ISqlEndpointExecutionService executionService,
        IOptions<GatewayOptions> gatewayOptions,
        ILoggerFactory loggerFactory)
    {
        var logger = loggerFactory.CreateLogger("Autheris.Api.SqlEndpoints");
        var ct = httpContext.RequestAborted;

        // F-DATA-01: reject a Parquet request that cannot be served before any query is executed
        var parquet = ResolveParquetService(httpContext);
        if (parquet.Requested && await ParquetResponseWriter.TryRejectUnavailableAsync(httpContext, parquet.Service, ct).ConfigureAwait(false))
        {
            return;
        }

        SqlErrorMapping mapped = default;
        try
        {
            Autheris.Domain.Model.SqlEndpointDefinition? precheckDefinition = null;
            bool precheckResolved = httpContext.RequestServices?.GetService<ISqlEndpointRegistry>()?.TryGet(name, out precheckDefinition) == true;
            if (precheckResolved && precheckDefinition != null && !IsServedByGet(precheckDefinition, logger))
            {
                await WriteMethodNotAllowedAsync(httpContext, ct).ConfigureAwait(false);
                return;
            }

            var rawInputs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            // repeated key becomes a list only for a key that names a LIST-declared parameter; a repeated key of a
            // scalar parameter is refused (no value in the error); every other key (format, paging, undeclared) stays the joined text as before.
            Autheris.Domain.Model.SqlEndpointDefinition? endpointDefinition = precheckDefinition;
            var definitionResolved = precheckResolved;
            foreach (var (k, v) in httpContext.Request.Query)
            {
                if (v.Count > 1 && !definitionResolved)
                {
                    httpContext.RequestServices?.GetService<ISqlEndpointRegistry>()?.TryGet(name, out endpointDefinition);
                    // Fail closed: without the definition a repeated key can not be classified, so it is never joined into a one-element list.
                    if (endpointDefinition is null)
                    {
                        throw new InvalidOperationException("Endpoint definition unavailable for a repeated query key.");
                    }

                    definitionResolved = true;
                }

                var declared = v.Count > 1
                    ? endpointDefinition?.Parameters.FirstOrDefault(p => string.Equals(p.Name, k, StringComparison.OrdinalIgnoreCase))
                    : null;
                if (declared is null)
                {
                    rawInputs[k] = v.ToString();
                }
                else if (declared.IsList)
                {
                    rawInputs[k] = v.Select(x => (object?)x).ToList();
                }
                else
                {
                    throw new TrinoSqlEngine.Ast.Emit.ClientListException(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.ListParamType);
                }
            }
            var result = await executionService.ExecuteEndpointAsync(
                name,
                rawInputs,
                httpContext.User,
                SqlEndpointInvocation.Get,
                ct).ConfigureAwait(false);

            await WriteResultAsync(httpContext, name, result, parquet, ct).ConfigureAwait(false);
        }
        catch (KeyNotFoundException)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The SQL endpoint was not found.", ct).ConfigureAwait(false);
        }
        catch (WebSqlPolicyException policyEx) when (policyEx.Code == TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.MethodNotAllowed)
        {
            await WriteMethodNotAllowedAsync(httpContext, ct).ConfigureAwait(false);
        }
        catch (TrinoSqlEngine.Ast.Emit.ClientListException listEx)
        {
            await WriteListErrorAsync(httpContext, listEx, ct).ConfigureAwait(false);
        }
        catch (ArgumentException argEx)
        {
            logger.LogWarning(argEx, "Invalid request when executing endpoint '{EndpointName}'.", name);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, WebSqlEndpoints.GenericBadRequestMessage, ct).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.HitLStepUpRequiredException stepUpEx)
        {
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.StepUpRequired,
                Autheris.Domain.Exceptions.HitLStepUpRequiredException.FixedMessage,
                ct,
                new Dictionary<string, object?> { ["ticketId"] = stepUpEx.TicketId }).ConfigureAwait(false);
        }
        catch (SecurityException secEx)
        {
            logger.LogWarning(secEx, "Security policy violation when executing endpoint '{EndpointName}'.", name);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied, WebSqlEndpoints.GenericForbiddenMessage, ct).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.GatewaySecurityException secEx)
        {
            logger.LogWarning(secEx, "Gateway security violation when executing endpoint '{EndpointName}'.", name);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied, WebSqlEndpoints.GenericForbiddenMessage, ct).ConfigureAwait(false);
        }
        catch (ScopeConcurrencyExceededException scEx)
        {
            logger.LogWarning("SQL endpoint '{EndpointName}' rejected due to scope concurrency limit.", name);
            await ApiProblems.WriteTooManyRequests(
                httpContext,
                ApiErrorCodes.ScopeConcurrencyExceeded,
                "Too many concurrent queries are active for this client scope. Retry later.",
                scEx.RetryAfterSeconds,
                ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception timeoutEx) when (DataAccessErrorClassifier.Classify(timeoutEx) == DataAccessErrorKind.Timeout || SqlFailureClassifier.IsExecutionTimeout(timeoutEx))
        {
            logger.LogWarning(timeoutEx, "SQL endpoint '{EndpointName}' timed out.", name);
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status504GatewayTimeout,
                ApiErrorCodes.GatewayTimeout,
                "The query exceeded the execution time limit.",
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (SqlCompilerErrorMapper.TryMap(ex, out mapped))
        {
            await WriteGovernedErrorAsync(httpContext, ex, mapped, logger, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Unexpected error executing SQL endpoint '{EndpointName}'.", name);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError, "An internal error occurred during query execution.", ct).ConfigureAwait(false);
        }
    }

    internal const string InvalidBodyMessage = "The request body must be a JSON object of endpoint parameters.";

    internal static async Task HandlePostEndpoint(
        string name,
        HttpContext httpContext,
        ISqlEndpointExecutionService executionService,
        IOptions<GatewayOptions> gatewayOptions,
        ILoggerFactory loggerFactory)
    {
        var logger = loggerFactory.CreateLogger("Autheris.Api.SqlEndpoints");
        var ct = httpContext.RequestAborted;

        if (httpContext.Request.ContentLength > 2 * 1024 * 1024)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, "Request body exceeds maximum size limit (2 MB).", ct).ConfigureAwait(false);
            return;
        }

        // F-DATA-01: reject a Parquet request that cannot be served before any query is executed
        var parquet = ResolveParquetService(httpContext);
        if (parquet.Requested && await ParquetResponseWriter.TryRejectUnavailableAsync(httpContext, parquet.Service, ct).ConfigureAwait(false))
        {
            return;
        }

        SqlErrorMapping mapped = default;
        try
        {
            if (httpContext.RequestServices?.GetService<ISqlEndpointRegistry>()?.TryGet(name, out var postDefinition) == true &&
                postDefinition != null)
            {
                var statementClass = SqlStatementClassifier.ClassifyEndpoint(postDefinition, logger);
                if (statementClass == RequestStatementClass.Write &&
                    await DmlRequestGuard.RefuseClassifiedDmlRequestAsync(
                        httpContext,
                        statementClass,
                        gatewayOptions.Value.IsWebSqlDmlAllowed,
                        logger,
                        ct,
                        keyPrefix: "sqlep-dml:").ConfigureAwait(false))
                {
                    return;
                }
            }

            Dictionary<string, object?>? rawInputs = null;
            // The body is read whether or not the request declares a Content-Length (chunked and HTTP/2 requests carry none).
            var (body, bodyError) = await EndpointSecurity.TryReadBodyAsync(httpContext.Request, 2 * 1024 * 1024, "Request body exceeds maximum size limit (2 MB).", ct).ConfigureAwait(false);
            if (bodyError is not null)
            {
                await bodyError.ExecuteAsync(httpContext).ConfigureAwait(false);
                return;
            }

            if (!string.IsNullOrWhiteSpace(body))
            {
                try
                {
                    rawInputs = JsonSerializer.Deserialize<Dictionary<string, object?>>(body, JsonOptions);
                }
                catch (JsonException)
                {
                    // A malformed body is a client error, never a 500: fixed text, and the parser detail (body excerpt) stays out of the log.
                    logger.LogWarning("SQL endpoint request body is not a valid JSON object. TraceId={TraceId}", httpContext.TraceIdentifier);
                    await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidJson, InvalidBodyMessage, ct).ConfigureAwait(false);
                    return;
                }
            }

            var result = await executionService.ExecuteEndpointAsync(
                name,
                rawInputs,
                httpContext.User,
                SqlEndpointInvocation.Post,
                ct).ConfigureAwait(false);

            await WriteResultAsync(httpContext, name, result, parquet, ct).ConfigureAwait(false);
        }
        catch (KeyNotFoundException)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The SQL endpoint was not found.", ct).ConfigureAwait(false);
        }
        catch (TrinoSqlEngine.Ast.Emit.ClientListException listEx)
        {
            await WriteListErrorAsync(httpContext, listEx, ct).ConfigureAwait(false);
        }
        catch (ArgumentException argEx)
        {
            logger.LogWarning(argEx, "Invalid request when executing endpoint '{EndpointName}'.", name);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest, WebSqlEndpoints.GenericBadRequestMessage, ct).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.HitLStepUpRequiredException stepUpEx)
        {
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.StepUpRequired,
                Autheris.Domain.Exceptions.HitLStepUpRequiredException.FixedMessage,
                ct,
                new Dictionary<string, object?> { ["ticketId"] = stepUpEx.TicketId }).ConfigureAwait(false);
        }
        catch (SecurityException secEx)
        {
            logger.LogWarning(secEx, "Security policy violation when executing endpoint '{EndpointName}'.", name);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied, WebSqlEndpoints.GenericForbiddenMessage, ct).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.GatewaySecurityException secEx)
        {
            logger.LogWarning(secEx, "Gateway security violation when executing endpoint '{EndpointName}'.", name);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied, WebSqlEndpoints.GenericForbiddenMessage, ct).ConfigureAwait(false);
        }
        catch (ScopeConcurrencyExceededException scEx)
        {
            logger.LogWarning("SQL endpoint '{EndpointName}' rejected due to scope concurrency limit.", name);
            await ApiProblems.WriteTooManyRequests(
                httpContext,
                ApiErrorCodes.ScopeConcurrencyExceeded,
                "Too many concurrent queries are active for this client scope. Retry later.",
                scEx.RetryAfterSeconds,
                ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return;
        }
        catch (Exception timeoutEx) when (DataAccessErrorClassifier.Classify(timeoutEx) == DataAccessErrorKind.Timeout || SqlFailureClassifier.IsExecutionTimeout(timeoutEx))
        {
            logger.LogWarning(timeoutEx, "SQL endpoint '{EndpointName}' timed out.", name);
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status504GatewayTimeout,
                ApiErrorCodes.GatewayTimeout,
                "The query exceeded the execution time limit.",
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (SqlCompilerErrorMapper.TryMap(ex, out mapped))
        {
            await WriteGovernedErrorAsync(httpContext, ex, mapped, logger, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Unexpected error executing SQL endpoint '{EndpointName}'.", name);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError, "An internal error occurred during query execution.", ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// A governed SQL error (compiler, limit, policy, DML, cost, quota, source drift) answers with its stable code and the fixed message of
    /// that code, as WebSQL does, instead of the generic 500. The statement is declared by the operator, not sent by the caller, so its
    /// position, any echoed name and the hint (which names the function, column or construct) are left out of the answer.
    /// </summary>
    internal static Task WriteGovernedErrorAsync(HttpContext httpContext, Exception ex, SqlErrorMapping mapped, ILogger logger, CancellationToken ct) =>
        SqlErrorResponse.WriteAsync(httpContext, ex, mapped with { Line = null, Column = null, Hint = null, Subject = null }, logger, "SQL endpoint", ct);

    private static Task WriteMethodNotAllowedAsync(HttpContext httpContext, CancellationToken ct)
    {
        httpContext.Response.Headers.Allow = "POST";
        return ApiProblems.WriteAsync(
            httpContext,
            StatusCodes.Status405MethodNotAllowed,
            TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.MethodNotAllowed,
            "This SQL endpoint cannot be executed via HTTP GET.",
            ct);
    }

    /// <summary>128 C-15: a list error answers 400 with its stable code and the fixed message of that code (no count, no name, no value), in every environment.</summary>
    internal static async Task WriteListErrorAsync(HttpContext httpContext, TrinoSqlEngine.Ast.Emit.ClientListException error, CancellationToken ct)
    {
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(error, out var mapped);
        var status = mapped.Status == 0 ? StatusCodes.Status400BadRequest : mapped.Status;
        // The mapper's fixed title is the detail; an unregistered code falls back to the status default inside ApiProblems.
        await ApiProblems.WriteAsync(httpContext, status, error.Code, mapped.Title ?? "The request is invalid.", ct).ConfigureAwait(false);
    }

    private static (bool Requested, IParquetExportService? Service) ResolveParquetService(HttpContext httpContext)
    {
        bool isParquet = ParquetContentNegotiation.IsParquetRequested(httpContext.Request) ||
            string.Equals(httpContext.Request.Query["format"], "parquet", StringComparison.OrdinalIgnoreCase);

        if (!isParquet)
        {
            return (false, null);
        }

        return (true, httpContext.RequestServices?.GetService<IParquetExportService>());
    }

    private static async Task WriteResultAsync(
        HttpContext httpContext,
        string endpointName,
        GovernedSqlResult result,
        (bool Requested, IParquetExportService? Service) parquet,
        CancellationToken ct)
    {
        if (parquet.Requested && parquet.Service != null)
        {
            // F-DATA-01: the governed (masked, row-filtered) result rows are written as Apache Parquet
            await ParquetResponseWriter.WriteAsync(httpContext, parquet.Service, endpointName, result.Rows, result.Columns, ct, result.Truncated).ConfigureAwait(false);
            return;
        }

        bool rawRows = httpContext.Request.Query.TryGetValue("format", out var formatVal) &&
                       (string.Equals(formatVal.ToString(), "rows", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(formatVal.ToString(), "raw", StringComparison.OrdinalIgnoreCase));

        httpContext.Response.ContentType = "application/json; charset=utf-8";
        httpContext.Response.StatusCode = StatusCodes.Status200OK;

        if (result.Truncated && !httpContext.Response.HasStarted)
        {
            httpContext.Response.Headers["X-Autheris-Truncated"] = "true";
        }

        if (rawRows)
        {
            await JsonSerializer.SerializeAsync(httpContext.Response.Body, result.Rows, JsonOptions, ct).ConfigureAwait(false);
        }
        else
        {
            var responseObj = new
            {
                columns = result.Columns,
                rows = result.Rows,
                rowCount = result.RowCount,
                truncated = result.Truncated
            };
            await JsonSerializer.SerializeAsync(httpContext.Response.Body, responseObj, JsonOptions, ct).ConfigureAwait(false);
        }
    }
}

public sealed record RegisterSqlEndpointRequest(
    string Name,
    string Sql,
    string? Summary = null,
    string? DataSource = null,
    string? HttpMethod = null,
    int? TimeoutSeconds = null,
    bool? Overwrite = null);

