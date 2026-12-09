namespace Autheris.Api.Endpoints;

using Autheris.Domain.Options.DataSources;
using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Serialization;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.OData.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Application.OData;
using Autheris.Api.Middleware;
using Autheris.Api.Endpoints.Caching;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

public static partial class ODataEndpoints
{
    public static IEndpointRouteBuilder MapODataEndpoints(this IEndpointRouteBuilder app, GatewayOptions gatewayOptions)
    {
        // Issue #447: every route of this group declares its ingress transport via endpoint metadata.
        var ingress = app.MapGroup("").WithIngressTransport(DataSourceTransportFlags.OData);
        // OData v4 / Power BI & Excel Direct Adapter Endpoints
        async Task<IResult> HandleServiceDocumentAsync(IODataHandler odataHandler, HttpContext context, IWebHostEnvironment env)
        {
            if (RequiresMetadataChallenge(gatewayOptions, env, context))
            {
                return Results.Challenge();
            }
            context.Response.Headers["OData-Version"] = "4.0";
            var serviceRoot = ResolveServiceRoot(context);
            var doc = await odataHandler.GetServiceDocumentAsync(serviceRoot, context.User, context.RequestAborted);
            return Results.Json(doc, contentType: "application/json;odata.metadata=minimal;charset=utf-8");
        }

        async Task<IResult> HandleMetadataAsync(
            IODataHandler odataHandler,
            HttpContext context,
            IWebHostEnvironment env)
        {
            if (RequiresMetadataChallenge(gatewayOptions, env, context))
            {
                return Results.Challenge();
            }
            context.Response.Headers["OData-Version"] = "4.0";
            var xml = await odataHandler.GetMetadataCsdlAsync(context.User, context.RequestAborted);
            return Results.Content(xml, "application/xml;charset=utf-8");
        }

        ingress.MapGet("/odata", HandleServiceDocumentAsync)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        ingress.MapGet("/odata/v4", HandleServiceDocumentAsync)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        ingress.MapGet("/odata/$batch", HandleBatchMethodNotAllowed)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        ingress.MapGet("/odata/v4/$batch", HandleBatchMethodNotAllowed)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        ingress.MapGet("/odata/$metadata", HandleMetadataAsync)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        ingress.MapGet("/odata/v4/$metadata", HandleMetadataAsync)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        bool IsOpenApiAuthorized(HttpContext context)
        {
            if (context.User?.Identity?.IsAuthenticated != true)
            {
                return false;
            }
            // G3: the generated spec lists the schema of ALL tenants and is not filtered per caller, so it is
            // restricted to global administrators. Tenant-scoped roles (DataOwner, SchemaAdmin, CatalogReader)
            // use the tenant-filtered $metadata / service document instead.
            return IsOpenApiAdmin(context.User);
        }

        IResult? CheckOpenApiAuth(HttpContext context)
        {
            if (IsOpenApiAuthorized(context))
            {
                return null;
            }
            // challenge (WWW-Authenticate) instead of a bare 401, so Kerberos/Negotiate clients can authenticate.
            return context.User?.Identity?.IsAuthenticated == true ? Results.Forbid() : Results.Challenge();
        }

        RouteHandlerBuilder ConfigureOpenApiAuth(RouteHandlerBuilder builder)
        {
            return builder.RequireAuthorization();
        }

        // Dynamic OpenAPI 3.1: one route for the whole spec, a single domain (?domain=) and a single entity schema
        // (?domain=&schema=&table=, the $ref target of modular specifications).
        ConfigureOpenApiAuth(ingress.MapGet("/odata/v4/$openapi", async (
            IDynamicOpenApiGenerator generator,
            IOpenApiCacheManager cacheManager,
            HttpContext context) =>
        {
            var authCheck = CheckOpenApiAuth(context);
            if (authCheck != null) return authCheck;

            var query = context.Request.Query;
            var domain = query["domain"].ToString();
            var schema = query["schema"].ToString();
            var table = query["table"].ToString();

            if (schema.Length > 0 || table.Length > 0)
            {
                if (domain.Length == 0 || schema.Length == 0 || table.Length == 0)
                {
                    return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "domain, schema and table must be given together.", context);
                }

                var json = TableIdentifier.TryCreate(domain, schema, table, out var entityTable)
                    ? await generator.GenerateEntitySchemaJsonAsync(entityTable, context.RequestAborted)
                    : null;
                if (json == null)
                {
                    // OData v4 error object (protocol allowlist, NL-SC-29): fixed message, no table-name echo.
                    return Results.Json(
                        new { error = new { code = "NotFound", message = "The requested entity set was not found." } },
                        statusCode: StatusCodes.Status404NotFound);
                }

                return ConditionalGet.Respond(context, System.Text.Encoding.UTF8.GetBytes(json), "application/json;charset=utf-8");
            }

            var domainScope = domain.Length == 0 ? null : domain;
            var format = query["format"].ToString();
            var accept = context.Request.Headers.Accept.ToString();
            bool isYaml = string.Equals(format, "yaml", StringComparison.OrdinalIgnoreCase) ||
                          accept.Contains("application/yaml", StringComparison.OrdinalIgnoreCase);

            var mode = query["mode"].ToString();
            bool isModular = string.Equals(mode, "modular", StringComparison.OrdinalIgnoreCase);

            var bytes = await cacheManager.GetOrAddAsync(
                domainScope: domainScope,
                isYaml: isYaml,
                isModular: isModular,
                factory: ct => isYaml
                    ? generator.GenerateOpenApiYamlAsync(domainScope, isModular, ct)
                    : generator.GenerateOpenApiJsonAsync(domainScope, isModular, ct),
                ct: context.RequestAborted);

            var contentType = isYaml ? "application/yaml;charset=utf-8" : "application/json;charset=utf-8";
            return ConditionalGet.Respond(context, bytes, contentType);
        })).WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        // Swagger UI: page under /ui/swagger (analogous to /graphql for Nitro).
        // The UI assets are served from the assembly (no CDN, offline-capable).
        // SEC M-03: the handler performs its own (Dev/authenticated) check for the page; assets are public static files.
        app.MapGet("/ui/swagger/{**path}", (string? path, HttpContext context, IWebHostEnvironment env) =>
            ServeSwagger(path, gatewayOptions, context, env))
            .AllowAnonymous().WithPublicDocument().WithAuditExemption("Developer swagger documentation and static assets");

        ingress.MapGet("/odata/{domain}/{schema}/{tableName}", HandleEntitySetRequestAsync)
           .WithDescription(DatasetDataEndpoints.DomainSegmentDescription)
           .WithMetadata(new ParquetOutputSupportedMetadata())
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        ingress.MapGet("/odata/v4/{domain}/{schema}/{tableName}", HandleEntitySetRequestAsync)
           .WithDescription(DatasetDataEndpoints.DomainSegmentDescription)
           .WithMetadata(new ParquetOutputSupportedMetadata())
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        ingress.MapGet("/odata/{domain}/{schema}/{tableName}/$count", HandleCountRequestAsync)
           .WithDescription(DatasetDataEndpoints.DomainSegmentDescription)
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        ingress.MapGet("/odata/v4/{domain}/{schema}/{tableName}/$count", HandleCountRequestAsync)
           .WithDescription(DatasetDataEndpoints.DomainSegmentDescription)
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        ingress.MapGet("/odata/{entitySetName}", HandleFlatEntitySetRequestAsync)
           .WithMetadata(new ParquetOutputSupportedMetadata())
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        ingress.MapGet("/odata/v4/{entitySetName}", HandleFlatEntitySetRequestAsync)
           .WithMetadata(new ParquetOutputSupportedMetadata())
           .RequireAuthorization()
           .WithAudit(AuditLevel.Full, AuditEventTypes.TableQuery);

        return app;
    }
}
