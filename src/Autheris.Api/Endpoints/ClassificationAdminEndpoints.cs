namespace Autheris.Api.Endpoints;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// Administration of the data classification vocabulary, classification mask rules, column classification
/// assignments and per-column mask overrides. Authority and scope isolation are enforced by
/// <see cref="IClassificationAdminService"/>; the caller identity always comes from the authenticated principal.
/// </summary>
public static partial class ClassificationAdminEndpoints
{
    private const string ClassificationsRoute = "/api/v1/governance/classifications";
    private const string ClassificationRoute = "/api/v1/governance/classifications/{code}";
    private const string ColumnRoute = "/api/v1/catalog/columns/{columnId}";

    public sealed record ClassificationDefinitionRequest(
        string DisplayName,
        string? Description = null,
        string? ParentCode = null,
        int RestrictionRank = 0,
        bool IsActive = true);

    public sealed record MaskRuleRequest(
        string MaskFunction,
        string? ParamsJson = null,
        string? KeyRef = null,
        string? CatalogText = null);

    public static IEndpointRouteBuilder MapClassificationAdminEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet(ClassificationsRoute, async (
            string? scope, HttpContext http, [FromServices] IClassificationAdminService service, CancellationToken ct) =>
        {
            if (!TryParseScope(scope, out var parsedScope))
            {
                return InvalidScope(http);
            }

            if (RequireScopeTenantSelection(http, parsedScope) is { } selection)
            {
                return selection;
            }

            var result = await service.ListClassificationsAsync(BuildCaller(http), parsedScope, ct).ConfigureAwait(false);
            return ToResult(result, http, rows => new { items = rows.Select(c => ToResponse(c)).ToArray() });
        })
        .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
        .WithTenantSelectionInHandler(GlobalOrTenantScope)
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        app.MapGet(ClassificationRoute, async (
            string code, string? scope, HttpContext http, [FromServices] IClassificationAdminService service, CancellationToken ct) =>
        {
            if (!TryParseScope(scope, out var parsedScope))
            {
                return InvalidScope(http);
            }

            if (RequireScopeTenantSelection(http, parsedScope) is { } selection)
            {
                return selection;
            }

            var caller = BuildCaller(http);
            var result = await service.GetClassificationAsync(caller, code, parsedScope, ct).ConfigureAwait(false);
            if (result.Status != ClassificationAdminStatus.Ok)
            {
                return ToResult(result, http, c => ToDetailResponse(c, null));
            }

            // The mask rule is read with the same caller, scope and authorization as the classification itself.
            var rule = await service.GetMaskRuleAsync(caller, code, parsedScope, ct).ConfigureAwait(false);
            var maskRule = rule.Status == ClassificationAdminStatus.Ok ? ToResponse(rule.Value!) : null;
            http.Response.Headers.ETag = IfMatchPrecondition.ToETag(ClassificationAdminService.EntityTag(result.Value!.Version));
            return Results.Ok(ToDetailResponse(result.Value!, maskRule));
        })
        .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
        .WithTenantSelectionInHandler(GlobalOrTenantScope)
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        app.MapPut(ClassificationRoute, async (
            string code, ClassificationDefinitionRequest? body, string? scope, HttpContext http,
            [FromServices] IClassificationAdminService service, [FromServices] IGovernanceCapabilities capabilities, CancellationToken ct) =>
        {
            if (DenyUnlessGovernance(http, capabilities) is { } denied)
            {
                return denied;
            }

            if (!TryParseScope(scope, out var parsedScope))
            {
                return InvalidScope(http);
            }

            if (RequireScopeTenantSelection(http, parsedScope) is { } selection)
            {
                return selection;
            }

            if (!DryRunQuery.TryRead(http, out var dryRun, out var dryRunError))
            {
                return dryRunError!;
            }

            if (body is null || !TryParseDefinition(body, out var input))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The classification definition is not valid.", http);
            }

            DryRunQuery.MarkAudit(http, dryRun);
            var result = await service.UpsertClassificationAsync(
                BuildCaller(http), code, input, parsedScope, IfMatchPrecondition.ReadDeferred(http), dryRun, ct).ConfigureAwait(false);
            return ToResult(result, http, c => WithETag(http, c.Version, ToResponse(c)));
        })
        .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
        .WithTenantSelectionInHandler(GlobalOrTenantScope)
        .WithAudit(AuditLevel.Full, AuditEventTypes.ClassificationChanged)
        .WithIfMatch()
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        app.MapPut(ClassificationRoute + "/mask-rule", async (
            string code, MaskRuleRequest? body, string? scope, HttpContext http,
            [FromServices] IClassificationAdminService service, [FromServices] IGovernanceCapabilities capabilities, CancellationToken ct) =>
        {
            if (DenyUnlessGovernance(http, capabilities) is { } denied)
            {
                return denied;
            }

            if (!TryParseScope(scope, out var parsedScope))
            {
                return InvalidScope(http);
            }

            if (RequireScopeTenantSelection(http, parsedScope) is { } selection)
            {
                return selection;
            }

            if (!DryRunQuery.TryRead(http, out var dryRun, out var dryRunError))
            {
                return dryRunError!;
            }

            if (body is null || !TryParseMaskRule(body, out var input))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The mask rule is not valid.", http);
            }

            DryRunQuery.MarkAudit(http, dryRun);
            var result = await service.UpsertMaskRuleAsync(
                BuildCaller(http), code, input, parsedScope, IfMatchPrecondition.ReadDeferred(http), dryRun, ct).ConfigureAwait(false);
            return ToResult(result, http, r => WithETag(http, r.Version, ToResponse(r)));
        })
        .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
        .WithTenantSelectionInHandler(GlobalOrTenantScope)
        .WithAudit(AuditLevel.Full, AuditEventTypes.MaskRuleChanged)
        .WithIfMatch()
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        return app.MapClassificationColumnEndpoints();
    }

    internal static ClassificationAdminCaller BuildCaller(HttpContext http)
    {
        var user = http.User;
        var sid = user.GetUserSid()?.Value ?? EndpointSecurity.GetCallerIdentity(http) ?? string.Empty;
        return new ClassificationAdminCaller(
            EndpointSecurity.GetRequestTenant(http),
            sid,
            EndpointSecurity.IsCanonicalClusterAdmin(user),
            GatewayPolicies.HasRequestRole(http, GatewayRole.GovernanceAdmin));
    }

    private const string GlobalOrTenantScope = "Serves the global vocabulary (scope=global) and the request tenant (scope=tenant); the handler requires the tenant header for the tenant form.";

    /// <summary>
    /// The tenant selection of a route with a global and a tenant form: a canonical ClusterAdmin names the tenant with the header for the tenant
    /// form, and the global form, which acts on no tenant, refuses a tenant override so a global change is never attributed to a header tenant.
    /// </summary>
    internal static IResult? RequireScopeTenantSelection(HttpContext http, ClassificationAdminScope scope)
    {
        if (scope != ClassificationAdminScope.Global)
        {
            return EndpointSecurity.RequireTenantSelectionForClusterAdmin(http);
        }

        return EndpointSecurity.IsTenantOverride(http)
            ? ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The global scope is not combinable with a tenant override.", http)
            : null;
    }

    internal static bool TryParseScope(string? scope, out ClassificationAdminScope parsed)
    {
        switch (scope)
        {
            case null or "" or "tenant":
                parsed = ClassificationAdminScope.Tenant;
                return true;
            case "global":
                parsed = ClassificationAdminScope.Global;
                return true;
            default:
                parsed = default;
                return false;
        }
    }

    internal static IResult InvalidScope(HttpContext http) =>
        ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The scope must be 'tenant' or 'global'.", http);

    internal static IResult ToResult<T>(ClassificationAdminResult<T> result, HttpContext http, Func<T, object> map) =>
        result.Status switch
        {
            ClassificationAdminStatus.Ok => Results.Ok(map(result.Value!)),
            ClassificationAdminStatus.NotFound => ApiProblems.NotFound(result.ErrorCode ?? ApiErrorCodes.ResourceNotFound, "The requested resource was not found.", http),
            ClassificationAdminStatus.Forbidden => ApiProblems.Forbidden(result.ErrorCode ?? ApiErrorCodes.AccessDenied, "The caller is not permitted to perform this classification change.", http),
            ClassificationAdminStatus.Conflict => ApiProblems.Conflict(result.ErrorCode ?? ApiErrorCodes.Conflict, "The classification is still referenced.", http),
            ClassificationAdminStatus.PreconditionFailed => IfMatchPrecondition.Failed(http),
            _ => ApiProblems.BadRequest(result.ErrorCode ?? ApiErrorCodes.BadRequest, "The classification request is not valid.", http)
        };

    /// <summary>
    /// Sets the entity tag (the row version) of a written classification or mask rule. A dry run answers the stored row's version, and no tag
    /// when there is no row yet (version 0): a tag is only ever one a stored row carries.
    /// </summary>
    internal static object WithETag(HttpContext http, int version, object response)
    {
        if (version > 0)
        {
            http.Response.Headers.ETag = IfMatchPrecondition.ToETag(ClassificationAdminService.EntityTag(version));
        }

        return response;
    }

    private static bool TryParseDefinition(ClassificationDefinitionRequest body, out ClassificationDefinitionInput input)
    {
        input = new ClassificationDefinitionInput(
            body.DisplayName,
            body.Description,
            body.ParentCode,
            body.RestrictionRank,
            body.IsActive);
        return true;
    }

    internal static bool TryParseMaskRule(MaskRuleRequest body, out MaskRuleInput input)
    {
        input = default!;
        if (!ClassificationMaskFunctions.TryParse(body.MaskFunction, out var function))
        {
            return false;
        }

        var text = CatalogTextVisibility.Visible;
        if (body.CatalogText is not null && !ClassificationCatalogTextVisibilities.TryParse(body.CatalogText, out text))
        {
            return false;
        }

        input = new MaskRuleInput(function, body.ParamsJson, body.KeyRef, text);
        return true;
    }

    private static object ToResponse(DataClassification c) => new
    {
        scope = c.Scope,
        code = c.Code,
        displayName = c.DisplayName,
        description = c.Description,
        parentCode = c.ParentCode,
        restrictionRank = c.RestrictionRank,
        isActive = c.IsActive,
        version = c.Version
    };

    /// <summary>The detail projection: the classification plus its mask rule (null when none is defined for the scope).</summary>
    private static object ToDetailResponse(DataClassification c, object? maskRule) => new
    {
        scope = c.Scope,
        code = c.Code,
        displayName = c.DisplayName,
        description = c.Description,
        parentCode = c.ParentCode,
        restrictionRank = c.RestrictionRank,
        isActive = c.IsActive,
        version = c.Version,
        maskRule
    };

    internal static object ToResponse(ClassificationMaskRule r) => new
    {
        scope = r.Scope,
        code = r.Code,
        maskFunction = ClassificationMaskFunctions.ToCode(r.MaskFunction),
        keyRef = r.KeyRef,
        catalogText = ClassificationCatalogTextVisibilities.ToCode(r.CatalogText),
        version = r.Version
    };

    /// <summary>Classification and mask-rule definitions are governance-owned; IT capacity alone never writes them.</summary>
    private static IResult? DenyUnlessGovernance(HttpContext http, IGovernanceCapabilities capabilities)
    {
        var security = http.GetSecurityContext();
        var tenant = security.ResolvedTenant ?? security.TenantId;
        return capabilities.IsGovernance(security.Principal ?? http.User, tenant)
            ? null
            : ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Only Data Governance may change classification definitions.", http);
    }
}
