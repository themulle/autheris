namespace Autheris.Api.Endpoints;

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Catalog.External;
using Autheris.Application.Common.Paging;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

public static class ExternalCatalogApiEndpoints
{
    private const string OpenApiResourceName = "Autheris.Api.Contracts.autheris-external-v1.openapi.json";
    private static readonly JsonSerializerOptions JsonOptions = Autheris.Api.Serialization.ApiJson.Apply(new(JsonSerializerDefaults.Web));
    private static readonly Lazy<string> CachedOpenApiJson = new(LoadEmbeddedOpenApiJson);

    public static IEndpointRouteBuilder MapExternalCatalogApiEndpoints(this IEndpointRouteBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        var catalogGroup = app.MapGroup("/api/v1/catalog")
            .WithIngressTransport(DataSourceTransportFlags.Rest);

        catalogGroup.MapGet("/objects", ListObjectsAsync)
            .RequireAuthorization(GatewayPolicies.CatalogRead)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        catalogGroup.MapGet("/objects/facets", GetFacetsAsync)
            .RequireAuthorization(GatewayPolicies.CatalogRead)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        catalogGroup.MapGet("/objects/{objectId}", GetObjectByIdAsync)
            .RequireAuthorization(GatewayPolicies.CatalogRead)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        catalogGroup.MapGet("/objects/{objectId}/relations", ListRelationsAsync)
            .RequireAuthorization(GatewayPolicies.CatalogRead)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        catalogGroup.MapGet("/changes", GetChangesAsync)
            .RequireAuthorization(GatewayPolicies.CatalogRead)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        var openApiGroup = app.MapGroup("/api/v1/openapi")
            .WithIngressTransport(DataSourceTransportFlags.Rest);

        openApiGroup.MapGet("/external.json", GetExternalOpenApiSpec)
            .WithName("GetExternalCatalogAndConsentOpenApiSpec")
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        return app;
    }

    internal static async Task<IResult> ListObjectsAsync(
        HttpContext context,
        ExternalCatalogReader reader,
        string? kind = null,
        string? domain = null,
        string? schema = null,
        string? owner = null,
        string? tag = null,
        string? protectionClass = null,
        bool? pii = null,
        long? sinceSeq = null,
        string? accessStatus = null,
        string? q = null,
        string? mode = null,
        string? sort = null,
        string? language = null,
        CancellationToken ct = default)
    {
        if (!TryResolveTenant(context, out var tenantId, out var denied))
        {
            return denied!;
        }

        if (!PageRequestBinder.TryBind(context.Request, PagingLimits.Standard, out var page, out var pageProblem, "since", "changedSince"))
        {
            return pageProblem!;
        }

        var query = new ExternalCatalogListQuery(
            Kind: kind,
            Domain: domain,
            Schema: schema,
            Owner: owner,
            Tag: tag,
            ProtectionClass: protectionClass,
            Pii: pii,
            SinceSeq: sinceSeq,
            Cursor: page.Cursor,
            PageSize: page.Limit,
            AccessStatus: accessStatus,
            Q: q,
            Mode: mode,
            Sort: sort,
            Language: language);

        var result = await reader.ListObjectsAsync(context.User, tenantId, query, ct).ConfigureAwait(false);
        return ToJsonOrProblemResult(context, result);
    }

    internal static async Task<IResult> GetFacetsAsync(
        HttpContext context,
        ExternalCatalogReader reader,
        string? accessStatus = null,
        string? q = null,
        string? mode = null,
        string? language = null,
        CancellationToken ct = default)
    {
        if (!TryResolveTenant(context, out var tenantId, out var denied))
        {
            return denied!;
        }

        var result = await reader.GetFacetsAsync(context.User, tenantId, accessStatus, q, mode, language, ct).ConfigureAwait(false);
        if (!result.IsSuccess)
        {
            return ToJsonOrProblemResult(context, result);
        }

        var json = JsonSerializer.Serialize(result.Value!, JsonOptions);
        if (Encoding.UTF8.GetByteCount(json) > ResolveMaxResponseBytes(context))
        {
            return ApiProblems.PayloadTooLarge("Catalog facets response exceeds the maximum allowed size.", context);
        }

        return RespondWithETag(context, json);
    }

    private static long ResolveMaxResponseBytes(HttpContext context)
    {
        var configured = context.RequestServices?.GetService<IOptions<GatewayOptions>>()?.Value?.GraphQL?.MaxResponseBytes;
        return configured is > 0 ? configured.Value : 10L * 1024 * 1024;
    }

    internal static async Task<IResult> GetObjectByIdAsync(
        string objectId,
        HttpContext context,
        ExternalCatalogReader reader,
        CancellationToken ct = default)
    {
        if (!TryResolveTenant(context, out var tenantId, out var denied))
        {
            return denied!;
        }

        var result = await reader.GetObjectAsync(context.User, tenantId, objectId, ct).ConfigureAwait(false);
        return ToJsonOrProblemResult(context, result);
    }

    internal static async Task<IResult> ListRelationsAsync(
        string objectId,
        HttpContext context,
        ExternalCatalogReader reader,
        string? direction = null,
        string? q = null,
        string? groupBy = null,
        CancellationToken ct = default)
    {
        if (!TryResolveTenant(context, out var tenantId, out var denied))
        {
            return denied!;
        }

        if (!PageRequestBinder.TryBind(context.Request, PagingLimits.Standard, out var page, out var pageProblem))
        {
            return pageProblem!;
        }

        var query = new ExternalCatalogRelationQuery(direction, q, page.Cursor, page.Limit, groupBy);
        var result = await reader.ListRelationsAsync(context.User, tenantId, objectId, query, ct).ConfigureAwait(false);
        return ToJsonOrProblemResult(context, result);
    }

    internal static async Task<IResult> GetChangesAsync(
        HttpContext context,
        ExternalCatalogReader reader,
        long sinceSeq = 0,
        CancellationToken ct = default)
    {
        if (!TryResolveTenant(context, out var tenantId, out var denied))
        {
            return denied!;
        }

        // The checkpoint is sinceSeq; the cursor only carries the sealed scan position of a page that found nothing visible.
        if (!PageRequestBinder.TryBind(context.Request, PagingLimits.Feed, out var page, out var pageProblem, "since"))
        {
            return pageProblem!;
        }

        var result = await reader.GetChangesAsync(context.User, tenantId, sinceSeq, page.Limit, page.Cursor, ct).ConfigureAwait(false);
        return ToJsonOrProblemResult(context, result);
    }

    internal static IResult GetExternalOpenApiSpec(HttpContext context) =>
        RespondWithETag(context, CachedOpenApiJson.Value);

    private static bool TryResolveTenant(HttpContext context, out TenantId tenantId, out IResult? error)
    {
        var claim = TenantClaimReader.Read(context.User);
        if (claim.Kind == ClaimTenantKind.Valid)
        {
            tenantId = claim.Tenant;
            error = null;
            return true;
        }

        if (claim.Kind == ClaimTenantKind.Invalid)
        {
            tenantId = default;
            error = ApiProblems.Forbidden(ApiErrorCodes.TenantClaimInvalid, "The caller tenant claim is invalid.", context);
            return false;
        }

        if (context.GetSecurityContext()?.ResolvedTenant is { Value: { Length: > 0 } } resolved)
        {
            tenantId = resolved;
            error = null;
            return true;
        }

        tenantId = default;
        error = ApiProblems.Forbidden(ApiErrorCodes.TenantUnresolved, "A valid tenant context is required for external catalog access.", context);
        return false;
    }

    private static IResult ToJsonOrProblemResult<T>(HttpContext context, ExternalCatalogResult<T> result)
    {
        if (!result.IsSuccess)
        {
            var err = result.Error!;
            if (err.StatusCode == StatusCodes.Status429TooManyRequests)
            {
                return ApiProblems.TooManyRequests(err.Code, err.Detail, context, err.RetryAfterSeconds ?? 1);
            }

            return ApiProblems.Problem(err.StatusCode, err.Code, err.Detail, context);
        }

        var json = JsonSerializer.Serialize(result.Value!, JsonOptions);
        return RespondWithETag(context, json);
    }

    private static IResult RespondWithETag(HttpContext context, string json)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json))).ToLowerInvariant();
        var eTag = $"\"{hash}\"";
        context.Response.Headers.ETag = eTag;
        context.Response.Headers.CacheControl = "private, no-cache";

        if (IfNoneMatchMatches(context.Request.Headers.IfNoneMatch.ToString(), eTag))
        {
            return Results.StatusCode(StatusCodes.Status304NotModified);
        }

        return Results.Content(json, "application/json; charset=utf-8");
    }

    private static bool IfNoneMatchMatches(string? headerValue, string eTag)
    {
        if (string.IsNullOrWhiteSpace(headerValue))
        {
            return false;
        }

        foreach (var rawCandidate in headerValue.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (string.Equals(rawCandidate, "*", StringComparison.Ordinal))
            {
                return true;
            }

            var candidate = rawCandidate.StartsWith("W/", StringComparison.OrdinalIgnoreCase)
                ? rawCandidate[2..].Trim()
                : rawCandidate;
            if (string.Equals(candidate, eTag, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string LoadEmbeddedOpenApiJson()
    {
        var assembly = typeof(ExternalCatalogApiEndpoints).Assembly;
        using var stream = assembly.GetManifestResourceStream(OpenApiResourceName)
            ?? throw new InvalidOperationException($"Embedded OpenAPI contract '{OpenApiResourceName}' not found.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }
}
