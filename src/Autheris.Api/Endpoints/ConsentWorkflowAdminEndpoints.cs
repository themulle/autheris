namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Support;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Common;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Application.Security;
using Autheris.Application.Webhooks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

/// <summary>
/// Admin endpoints for consent workflow routes, external workflow systems, and controlled open-request rerouting.
/// </summary>
public static partial class ConsentWorkflowAdminEndpoints
{
    public static IEndpointRouteBuilder MapConsentWorkflowAdminEndpoints(this IEndpointRouteBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        var group = app.MapGroup("/api/v1/admin/consent")
            .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
            .WithAudit(AuditLevel.Full, AuditEventTypes.ConsentWorkflowConfigChanged);

        group.MapGet("/routes", ListRoutesAsync)
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        group.MapPut("/routes/{scopeKind}/{scopeRef}", UpsertRouteAsync).WithIfMatch();
        group.MapGet("/routes/{scopeKind}/{scopeRef}", GetRouteAsync)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        group.MapDelete("/routes/{scopeKind}/{scopeRef}", DeleteRouteAsync);

        group.MapPut("/external-systems/{id:guid}", UpsertExternalSystemAsync).WithIfMatch();
        group.MapGet("/external-systems/{id:guid}", GetExternalSystemAsync)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        group.MapPost("/external-systems/{id:guid}/disable", DisableExternalSystemAsync);

        group.MapPost("/requests/reroute", RerouteRequestsAsync);

        app.MapGet("/api/v1/admin/consent/grant-records/{grantId:guid}/export", ExportGrantRecordAsync)
            .RequireAuthorization(GatewayPolicies.AuditRead)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.AuditExport);

        return app;
    }

    internal static async Task<IResult> UpsertRouteAsync(
        string scopeKind,
        string scopeRef,
        UpsertWorkflowRouteRequest? body,
        HttpContext context,
        IConsentWorkflowAdminRepository adminRepo,
        IConsentWorkflowConfigRepository configRepo,
        TimeProvider? timeProvider,
        CancellationToken ct)
    {
        if (!DryRunQuery.TryRead(context, out var dryRun, out var dryRunError))
        {
            return dryRunError!;
        }

        if (!IfMatchPrecondition.TryRead(context, required: true, out var ifMatch, out var ifMatchError))
        {
            return ifMatchError!;
        }

        if (body is null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Request body is required.");
        }

        if (!TryParseScopeKind(scopeKind, out var parsedScope))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Unsupported route scopeKind.");
        }

        if (!TryParseWorkflowMode(body.Mode, out var parsedMode))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Unsupported workflow mode.");
        }

        if (body.MaxDurationDays <= 0 || body.RequestTimeoutDays <= 0)
        {
            return SafeErrorResults.Problem(
                StatusCodes.Status422UnprocessableEntity,
                ApiErrorCodes.BadRequest,
                "Route duration, timeout, and notice lead hours must be positive.",
                context);
        }

        var (tenantId, actorSid) = ResolveTenantAndActor(context);
        var normalizedScopeRef = parsedScope == WorkflowRouteScopeKind.Tenant
            ? "*"
            : scopeRef.Trim();
        if (string.IsNullOrWhiteSpace(normalizedScopeRef))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Route scopeRef is required.");
        }

        if (parsedMode == ConsentWorkflowMode.External)
        {
            if (!body.ExternalSystemId.HasValue)
            {
                return SafeErrorResults.Problem(
                    StatusCodes.Status422UnprocessableEntity,
                    ApiErrorCodes.BadRequest,
                    "External workflow routes require externalSystemId.",
                    context);
            }

            var system = await configRepo.GetExternalWorkflowSystemAsync(
                tenantId, body.ExternalSystemId.Value, ct).ConfigureAwait(false);
            if (system is null || !system.Enabled)
            {
                return SafeErrorResults.Problem(
                    StatusCodes.Status422UnprocessableEntity,
                    ApiErrorCodes.BadRequest,
                    "Referenced external workflow system was not found or is disabled.",
                    context);
            }

            // Issue #1161: an observer (or a system with an unrecognised role) is never a route target.
            if (system.Role != ExternalWorkflowSystemRole.Workflow)
            {
                return SafeErrorResults.Problem(
                    StatusCodes.Status422UnprocessableEntity,
                    ApiErrorCodes.BadRequest,
                    "Referenced external workflow system is not a workflow system.",
                    context);
            }
        }

        if (parsedScope == WorkflowRouteScopeKind.Domain)
        {
            var tenantRoute = await adminRepo.GetWorkflowRouteAsync(
                tenantId, WorkflowRouteScopeKind.Tenant, "*", ct).ConfigureAwait(false);
            if (tenantRoute is not null && body.MaxDurationDays > tenantRoute.MaxDurationDays)
            {
                return SafeErrorResults.Problem(
                    StatusCodes.Status422UnprocessableEntity,
                    ConsentDecisionErrorCodes.ValidityExceedsMaximum,
                    "Domain route maxDurationDays cannot exceed the tenant route maximum.",
                    context);
            }
        }

        // The precondition is judged on this read; the store then writes only if the row is still the one read (its row version).
        var current = await adminRepo.GetWorkflowRouteAsync(tenantId, parsedScope, normalizedScopeRef, ct).ConfigureAwait(false);
        if (!EntityTagMatch.Matches(ifMatch, current is null ? null : RouteETag(current)))
        {
            return IfMatchPrecondition.Failed(context);
        }

        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        var route = new ConsentWorkflowRoute(
            tenantId.Value,
            parsedScope,
            normalizedScopeRef,
            parsedMode,
            parsedMode == ConsentWorkflowMode.External ? body.ExternalSystemId : null,
            body.MaxDurationDays,
            body.RequestTimeoutDays,
            body.RequireResolvableApprover ?? true,
            actorSid,
            now);

        DryRunQuery.MarkAudit(context, dryRun);
        if (dryRun)
        {
            return RouteResult(context, route);
        }

        ConsentWorkflowRoute saved;
        try
        {
            saved = await adminRepo.UpsertWorkflowRouteAsync(route, current?.RowVersion ?? 0, ct).ConfigureAwait(false);
        }
        catch (ResourcePreconditionFailedException)
        {
            return IfMatchPrecondition.Failed(context);
        }
        catch (ConsentDecisionException ex) when (ex.ErrorCode == ConsentDecisionErrorCodes.ExternalSystemRoleConflict)
        {
            return SafeErrorResults.Problem(StatusCodes.Status409Conflict, ex.ErrorCode, RouteTargetConflictDetail, context);
        }

        return RouteResult(context, saved);
    }

    /// <summary>Hard cap of routes in the list response; the response says so when it is exceeded.</summary>
    internal const int MaxListedRoutes = 1000;

    internal static async Task<IResult> ListRoutesAsync(
        HttpContext context,
        IConsentWorkflowAdminRepository adminRepo,
        CancellationToken ct)
    {
        // The caller's tenant only: there is deliberately no tenant parameter.
        var (tenantId, _) = ResolveTenantAndActor(context);
        var routes = await adminRepo.ListWorkflowRoutesAsync(tenantId, ct).ConfigureAwait(false);
        return Results.Ok(new
        {
            items = routes.Take(MaxListedRoutes).Select(ToRouteResponse).ToArray(),
            truncated = routes.Count > MaxListedRoutes
        });
    }

    internal static async Task<IResult> GetRouteAsync(
        string scopeKind,
        string scopeRef,
        HttpContext context,
        IConsentWorkflowAdminRepository adminRepo,
        CancellationToken ct)
    {
        if (!TryParseScopeKind(scopeKind, out var parsedScope))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Unsupported route scopeKind.");
        }

        var (tenantId, _) = ResolveTenantAndActor(context);
        var normalizedScopeRef = parsedScope == WorkflowRouteScopeKind.Tenant ? "*" : scopeRef.Trim();
        if (normalizedScopeRef.Length == 0)
        {
            // A whitespace-only scopeRef names no route: answer like an unknown route instead of reaching the repository guard.
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "Workflow route was not found.");
        }

        var route = await adminRepo.GetWorkflowRouteAsync(tenantId, parsedScope, normalizedScopeRef, ct).ConfigureAwait(false);
        return route is null
            ? ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "Workflow route was not found.")
            : RouteResult(context, route);
    }

    internal static async Task<IResult> DeleteRouteAsync(
        string scopeKind,
        string scopeRef,
        HttpContext context,
        IConsentWorkflowAdminRepository adminRepo,
        CancellationToken ct)
    {
        if (!TryParseScopeKind(scopeKind, out var parsedScope))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Unsupported route scopeKind.");
        }

        var (tenantId, _) = ResolveTenantAndActor(context);
        var normalizedScopeRef = parsedScope == WorkflowRouteScopeKind.Tenant ? "*" : scopeRef.Trim();
        if (normalizedScopeRef.Length == 0)
        {
            // A whitespace-only scopeRef names no route: answer like an unknown route instead of reaching the repository guard.
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "Workflow route was not found.");
        }

        var deleted = await adminRepo.DeleteWorkflowRouteAsync(tenantId, parsedScope, normalizedScopeRef, ct).ConfigureAwait(false);
        return deleted
            ? Results.NoContent()
            : ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "Workflow route was not found.");
    }

    internal static async Task<IResult> UpsertExternalSystemAsync(
        Guid id,
        UpsertExternalSystemRequest? body,
        HttpContext context,
        IConsentWorkflowAdminRepository adminRepo,
        IConsentWorkflowConfigRepository configRepo,
        IHostEnvironment environment,
        TimeProvider? timeProvider,
        CancellationToken ct)
    {
        if (!DryRunQuery.TryRead(context, out var dryRun, out var dryRunError))
        {
            return dryRunError!;
        }

        if (!IfMatchPrecondition.TryRead(context, required: true, out var ifMatch, out var ifMatchError))
        {
            return ifMatchError!;
        }

        if (body is null
            || string.IsNullOrWhiteSpace(body.Name)
            || string.IsNullOrWhiteSpace(body.ClientId))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "name and clientId are required.");
        }

        var requestedRole = (ExternalWorkflowSystemRole?)null;
        if (body.Role is not null)
        {
            if (!ExternalWorkflowSystemRoleMapping.TryParseApi(body.Role, out var parsedRole))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "role must be 'Workflow' or 'Observer'.");
            }

            requestedRole = parsedRole;
        }

        var (tenantId, actorSid) = ResolveTenantAndActor(context);
        var existing = await configRepo.GetExternalWorkflowSystemAsync(tenantId, id, ct).ConfigureAwait(false);

        // The read is tenant-scoped: a system of another tenant and an unknown id give the same answer.
        if (!EntityTagMatch.Matches(ifMatch, existing is null ? null : ExternalSystemETag(existing)))
        {
            return IfMatchPrecondition.Failed(context);
        }

        ExternalWorkflowSystemRole role;
        try
        {
            role = ResolveRole(requestedRole, existing);
        }
        catch (ConsentDecisionException ex) when (ex.ErrorCode == ConsentDecisionErrorCodes.ExternalSystemRoleConflict)
        {
            return SafeErrorResults.Problem(StatusCodes.Status409Conflict, ex.ErrorCode, ExternalSystemRoleConflictDetail, context);
        }

        var hasWebhookUrl = !string.IsNullOrWhiteSpace(body.WebhookUrl);
        string normalizedWebhookUrl;
        string protectedSecret;
        if (!hasWebhookUrl)
        {
            if (role != ExternalWorkflowSystemRole.Observer)
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "name, clientId, and webhookUrl are required.");
            }

            if (!string.IsNullOrEmpty(body.WebhookSecret))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "webhookSecret cannot be set without webhookUrl.");
            }

            normalizedWebhookUrl = string.Empty;
            protectedSecret = string.Empty;
        }
        else
        {
            if (!Uri.TryCreate(body.WebhookUrl, UriKind.Absolute, out var parsedUrl))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "webhookUrl must be a valid absolute URL.");
            }

            try
            {
                var egress = context.RequestServices.GetService<Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>>()?.Value.Egress;
                var allowlist = EgressAllowlist.Create(egress, EgressIntegrations.Webhooks);
                EgressUrlPolicy.ValidateStatic(parsedUrl, environment.IsDevelopment(), allowlist: allowlist);
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or ArgumentException)
            {
                return SafeErrorResults.Problem(
                    StatusCodes.Status422UnprocessableEntity,
                    ApiErrorCodes.BadRequest,
                    "webhookUrl violates outbound egress policy.",
                    context);
            }

            if (!string.IsNullOrEmpty(body.WebhookSecret))
            {
                var protector = context.RequestServices.GetService<IWebhookSecretProtector>();
                if (protector is null || !protector.IsAvailable)
                {
                    return SafeErrorResults.Problem(
                        StatusCodes.Status503ServiceUnavailable,
                        ApiErrorCodes.ServiceUnavailable,
                        "The webhook secret protector is not available.",
                        context);
                }

                protectedSecret = protector.Protect(tenantId.Value, id.ToString("D"), body.WebhookSecret);
            }
            else if (existing is not null && !string.IsNullOrEmpty(existing.WebhookSecretProtected))
            {
                protectedSecret = existing.WebhookSecretProtected;
            }
            else
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "webhookSecret is required when configuring a webhook.");
            }

            normalizedWebhookUrl = body.WebhookUrl!.Trim();
        }

        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        var system = new ExternalWorkflowSystem(
            id,
            tenantId.Value,
            body.Name.Trim(),
            body.ClientId.Trim(),
            normalizedWebhookUrl,
            protectedSecret,
            body.Enabled ?? true,
            existing?.CreatedBy ?? actorSid,
            existing?.CreatedAt ?? now,
            (body.Enabled ?? true) ? null : existing?.DisabledAt ?? now,
            role);

        DryRunQuery.MarkAudit(context, dryRun);
        if (dryRun)
        {
            return ExternalSystemResult(context, system);
        }

        ExternalWorkflowSystem saved;
        try
        {
            saved = await adminRepo.UpsertExternalWorkflowSystemAsync(system, existing?.RowVersion ?? 0, ct).ConfigureAwait(false);
        }
        catch (ResourcePreconditionFailedException)
        {
            return IfMatchPrecondition.Failed(context);
        }
        catch (ConsentDecisionException ex) when (ex.ErrorCode == ConsentDecisionErrorCodes.ExternalSystemRoleConflict)
        {
            return SafeErrorResults.Problem(StatusCodes.Status409Conflict, ex.ErrorCode, ExternalSystemRoleConflictDetail, context);
        }

        return ExternalSystemResult(context, saved);
    }

    internal static async Task<IResult> GetExternalSystemAsync(
        Guid id,
        HttpContext context,
        IConsentWorkflowConfigRepository configRepo,
        CancellationToken ct)
    {
        var (tenantId, _) = ResolveTenantAndActor(context);
        var system = await configRepo.GetExternalWorkflowSystemAsync(tenantId, id, ct).ConfigureAwait(false);
        return system is null
            ? ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "External workflow system was not found.")
            : ExternalSystemResult(context, system);
    }

    internal static async Task<IResult> DisableExternalSystemAsync(
        Guid id,
        HttpContext context,
        IConsentWorkflowAdminRepository adminRepo,
        TimeProvider? timeProvider,
        CancellationToken ct)
    {
        var (tenantId, actorSid) = ResolveTenantAndActor(context);
        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        var (system, rerouteResult) = await adminRepo.DisableExternalWorkflowSystemAsync(
            tenantId, id, actorSid, now, ct).ConfigureAwait(false);

        if (system is null)
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "External workflow system was not found.");
        }

        return Results.Ok(new
        {
            system = ToExternalSystemResponse(system),
            reroutedCount = rerouteResult.ReroutedCount,
            reroutedRequestIds = rerouteResult.ReroutedRequestIds
        });
    }

    internal static async Task<IResult> RerouteRequestsAsync(
        RerouteRequestsBody? body,
        HttpContext context,
        IConsentWorkflowAdminRepository adminRepo,
        IConsentWorkflowConfigRepository configRepo,
        TimeProvider? timeProvider,
        CancellationToken ct)
    {
        if (body is null || !TryParseWorkflowMode(body.TargetMode, out var targetMode))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "A valid targetMode is required.");
        }

        ConsentWorkflowMode? fromMode = null;
        if (!string.IsNullOrWhiteSpace(body.FromMode))
        {
            if (!TryParseWorkflowMode(body.FromMode, out var parsedFrom))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Invalid fromMode.");
            }

            fromMode = parsedFrom;
        }

        var (tenantId, actorSid) = ResolveTenantAndActor(context);
        if (targetMode == ConsentWorkflowMode.External)
        {
            if (!body.TargetExternalSystemId.HasValue)
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "targetExternalSystemId is required for external targetMode.");
            }

            var targetSystem = await configRepo.GetExternalWorkflowSystemAsync(
                tenantId, body.TargetExternalSystemId.Value, ct).ConfigureAwait(false);
            if (targetSystem is null || !targetSystem.Enabled)
            {
                return SafeErrorResults.Problem(
                    StatusCodes.Status422UnprocessableEntity,
                    ApiErrorCodes.BadRequest,
                    "Target external workflow system was not found or is disabled.",
                    context);
            }

            // Issue #1161: open requests are never handed to an observer (or a system with an unrecognised role).
            if (targetSystem.Role != ExternalWorkflowSystemRole.Workflow)
            {
                return SafeErrorResults.Problem(
                    StatusCodes.Status422UnprocessableEntity,
                    ApiErrorCodes.BadRequest,
                    "Target external workflow system is not a workflow system.",
                    context);
            }
        }

        try
        {
            var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
            var result = await adminRepo.RerouteOpenRequestsAsync(
                tenantId,
                body.FromExternalSystemId,
                fromMode,
                targetMode,
                body.TargetExternalSystemId,
                actorSid,
                now,
                body.RequestIds,
                ct).ConfigureAwait(false);

            return Results.Ok(new
            {
                reroutedCount = result.ReroutedCount,
                rejectedCount = result.RejectedCount,
                reroutedRequestIds = result.ReroutedRequestIds
            });
        }
        catch (ConsentDecisionException ex)
        {
            return SafeErrorResults.Problem(
                ex.StatusCode,
                ex.ErrorCode,
                "One or more targeted requests cannot be rerouted.",
                context);
        }
    }

    private static (TenantId TenantId, string ActorSid) ResolveTenantAndActor(HttpContext context)
    {
        var security = EndpointSecurity.GetSecurityContext(context);
        var tenantId = security?.TenantId ?? EndpointSecurity.GetRequestTenant(context);
        var actorSid = security?.UserSid.Value
            ?? context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value
            ?? context.User.FindFirst("sub")?.Value
            ?? "SYSTEM";
        return (tenantId, actorSid);
    }

    private static bool TryParseScopeKind(string? value, out WorkflowRouteScopeKind scopeKind)
    {
        switch (value?.Trim().ToUpperInvariant())
        {
            case "TENANT":
                scopeKind = WorkflowRouteScopeKind.Tenant;
                return true;
            case "DOMAIN":
                scopeKind = WorkflowRouteScopeKind.Domain;
                return true;
            default:
                scopeKind = default;
                return false;
        }
    }

    private static bool TryParseWorkflowMode(string? value, out ConsentWorkflowMode mode)
    {
        switch (value?.Trim().ToUpperInvariant())
        {
            case "INTERNAL":
                mode = ConsentWorkflowMode.Internal;
                return true;
            case "EXTERNAL":
                mode = ConsentWorkflowMode.External;
                return true;
            default:
                mode = default;
                return false;
        }
    }

    /// <summary>Entity tag of a route: its stored fields without the timestamp the store may round.</summary>
    internal static string RouteETag(ConsentWorkflowRoute route) => ContentEntityTag.Of(
        route.TenantId,
        route.ScopeKind.ToSqlString(),
        route.ScopeRef,
        route.Mode.ToSqlString(),
        route.ExternalSystemId?.ToString("D"),
        ContentEntityTag.Format(route.MaxDurationDays),
        ContentEntityTag.Format(route.RequestTimeoutDays),
        route.RequireResolvableApprover ? "1" : "0",
        route.UpdatedBy);

    /// <summary>Entity tag of an external system; the protected webhook secret enters only the one-way hash.</summary>
    internal static string ExternalSystemETag(ExternalWorkflowSystem system) => ContentEntityTag.Of(
        system.Id.ToString("D"),
        system.TenantId,
        system.Name,
        system.ClientId,
        system.WebhookUrl,
        system.WebhookSecretProtected,
        system.Enabled ? "1" : "0",
        system.Role.ToApiString());

    private static IResult RouteResult(HttpContext context, ConsentWorkflowRoute route)
    {
        context.Response.Headers.ETag = IfMatchPrecondition.ToETag(RouteETag(route));
        return Results.Ok(ToRouteResponse(route));
    }

    private static IResult ExternalSystemResult(HttpContext context, ExternalWorkflowSystem system)
    {
        context.Response.Headers.ETag = IfMatchPrecondition.ToETag(ExternalSystemETag(system));
        return Results.Ok(ToExternalSystemResponse(system));
    }

    private static object ToRouteResponse(ConsentWorkflowRoute route) => new
    {
        tenantId = route.TenantId,
        scopeKind = route.ScopeKind.ToSqlString(),
        scopeRef = route.ScopeRef,
        mode = route.Mode.ToSqlString(),
        externalSystemId = route.ExternalSystemId,
        maxDurationDays = route.MaxDurationDays,
        requestTimeoutDays = route.RequestTimeoutDays,
        requireResolvableApprover = route.RequireResolvableApprover,
        updatedBy = route.UpdatedBy,
        updatedAt = route.UpdatedAt
    };

    private static object ToExternalSystemResponse(ExternalWorkflowSystem system) => new
    {
        id = system.Id,
        tenantId = system.TenantId,
        name = system.Name,
        clientId = system.ClientId,
        webhookUrl = system.HasWebhook ? system.WebhookUrl : null,
        delivery = system.HasWebhook ? "push" : "pull",
        enabled = system.Enabled,
        createdBy = system.CreatedBy,
        createdAt = system.CreatedAt,
        disabledAt = system.DisabledAt,
        role = system.Role.ToApiString()
    };

    private const string RouteTargetConflictDetail =
        "The referenced external workflow system changed concurrently and is no longer an enabled workflow system.";

    private const string ExternalSystemRoleConflictDetail =
        "The role of the external workflow system cannot be changed: it is referenced by a route or a pending request, "
        + "or its stored role is not recognised.";

    /// <summary>
    /// The role a saved system gets (issue #1161): the requested one; without a request the existing role is kept (an update never flips an
    /// observer back to a workflow system); a new system defaults to <see cref="ExternalWorkflowSystemRole.Workflow"/>. An unrecognised
    /// stored role is never carried over silently: the caller must state the role.
    /// </summary>
    internal static ExternalWorkflowSystemRole ResolveRole(ExternalWorkflowSystemRole? requested, ExternalWorkflowSystem? existing)
    {
        if (requested is { } explicitRole)
        {
            return explicitRole;
        }

        if (existing is null)
        {
            return ExternalWorkflowSystemRole.Workflow;
        }

        return existing.Role == ExternalWorkflowSystemRole.Unknown
            ? throw new ConsentDecisionException(
                ConsentDecisionErrorCodes.ExternalSystemRoleConflict, "The stored role is not recognised; state the role explicitly.", 409)
            : existing.Role;
    }

    public sealed record UpsertWorkflowRouteRequest(
        string Mode,
        Guid? ExternalSystemId,
        int MaxDurationDays,
        int RequestTimeoutDays = 30,
        bool? RequireResolvableApprover = true);

    public sealed record UpsertExternalSystemRequest(
        string Name,
        string ClientId,
        string? WebhookUrl = null,
        string? WebhookSecret = null,
        bool? Enabled = true,
        string? Role = null);

    public sealed record RerouteRequestsBody(
        string TargetMode,
        Guid? TargetExternalSystemId = null,
        Guid? FromExternalSystemId = null,
        string? FromMode = null,
        IReadOnlyList<Guid>? RequestIds = null);
}
