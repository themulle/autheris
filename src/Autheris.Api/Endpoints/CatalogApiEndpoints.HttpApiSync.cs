namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Sync;
using Autheris.Domain.Audit;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// Declarative HTTP/REST API Git synchronisation routes (<c>POST /api/v1/catalog/apis/sync/plan</c> and
/// <c>POST /api/v1/catalog/apis/sync/apply</c>). Callable only by the tenant's <c>DataProductSync</c> identity;
/// read-only tokens may run <c>plan</c> but are refused on <c>apply</c>.
/// </summary>
public static partial class CatalogApiEndpoints
{
    private const int MaxHttpApiSyncBodyBytes = 4 * 1024 * 1024;
    private const string HttpApiSyncRejectedCode = "HTTP_API_SYNC_REJECTED";

    private static readonly JsonSerializerOptions HttpApiSyncJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private static void MapHttpApiSyncRoutes(RouteGroupBuilder group)
    {
        group.MapPost("/apis/sync/plan", (HttpContext context, HttpApiSyncService service) =>
                HttpApiSyncAsync(context, service, apply: false))
            .RequireAuthorization(GatewayPolicies.ProductSync)
            .WithRequestBodyLimit(MaxHttpApiSyncBodyBytes)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapPost("/apis/sync/apply", (HttpContext context, HttpApiSyncService service) =>
                HttpApiSyncAsync(context, service, apply: true))
            .RequireAuthorization(GatewayPolicies.ProductSync)
            .WithRequestBodyLimit(MaxHttpApiSyncBodyBytes)
            .WithAudit(AuditLevel.Full, AuditEventTypes.HttpApiSyncApplied);
    }

    internal sealed record HttpApiSyncFileBody(string? Path, string? Content, bool Symlink = false);

    internal sealed record HttpApiSyncBody(string? Commit, List<HttpApiSyncFileBody>? Files);

    internal static async Task<IResult> HttpApiSyncAsync(HttpContext context, HttpApiSyncService service, bool apply)
    {
        var security = EndpointSecurity.GetSecurityContext(context);
        if (!security.HasRole(GatewayRole.DataProductSync))
        {
            return ApiProblems.Forbidden(
                ApiErrorCodes.AccessDenied,
                "Only the synchronisation identity may call the HTTP API synchronisation endpoints.",
                context);
        }

        if (apply && context.User.IsReadOnly())
        {
            return ApiProblems.Forbidden(
                ApiErrorCodes.ReadOnlyToken,
                "A read-only token cannot apply an HTTP API synchronisation.",
                context);
        }

        var (rawJson, tooLarge) = await EndpointSecurity.TryReadBodyAsync(
            context.Request,
            MaxHttpApiSyncBodyBytes,
            "The HTTP API synchronisation payload exceeds the maximum allowed size (4 MB).",
            context.RequestAborted).ConfigureAwait(false);
        if (rawJson is null)
        {
            return tooLarge!;
        }

        HttpApiSyncBody? body;
        try
        {
            body = JsonSerializer.Deserialize<HttpApiSyncBody>(rawJson, HttpApiSyncJsonOptions);
        }
        catch (JsonException ex)
        {
            ApiProblems.LogFailure(context, ex, ApiErrorCodes.InvalidJson);
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidJson, "The request body is not valid JSON.", context);
        }

        if (body is null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The request body is empty.", context);
        }

        var isClusterAdmin = EndpointSecurity.IsCanonicalClusterAdmin(context.User);
        var caller = new HttpApiSyncCaller(security.UserSid, security.TenantId, isClusterAdmin, ViaSyncPath: true);
        var request = new HttpApiSyncRequest(
            caller,
            body.Commit ?? string.Empty,
            (body.Files ?? []).Select(static f => new HttpApiSyncFile(f.Path ?? string.Empty, f.Content ?? string.Empty, f.Symlink)).ToList());

        try
        {
            var result = apply
                ? await service.ApplyAsync(request, context.RequestAborted).ConfigureAwait(false)
                : await service.PlanAsync(request, context.RequestAborted).ConfigureAwait(false);

            return Results.Ok(new
            {
                commit = result.Commit,
                applied = result.Applied,
                created = result.Count(HttpApiSyncAction.Create),
                updated = result.Count(HttpApiSyncAction.Update),
                unchanged = result.Count(HttpApiSyncAction.Unchanged),
                deactivated = result.Count(HttpApiSyncAction.Deactivate),
                drift = result.Count(HttpApiSyncAction.Drift),
                warnings = result.Warnings,
                items = result.Items.Select(static i => new
                {
                    domain = i.Domain,
                    schema = i.Schema,
                    name = i.Name,
                    sourceName = i.SourceName,
                    action = i.Action.ToString(),
                    reason = i.Reason
                })
            });
        }
        catch (HttpApiSyncRejectedException ex)
        {
            var filePart = ex.FileIndex is >= 0 ? $", file {ex.FileIndex}" : string.Empty;
            return ApiProblems.Unprocessable(
                HttpApiSyncRejectedCode,
                $"The commit was rejected ({ex.Reason}{filePart}); nothing was applied.",
                context);
        }
    }
}
