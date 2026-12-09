namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Grants;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Provisioning;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

/// <summary>
/// The one grant list: <c>GET /api/v1/grants</c>. What a caller sees is decided by <see cref="IGrantListService"/> from the verified
/// request (never from a parameter); the projection of each row is the per-view whitelist of <see cref="GrantProjection"/>.
/// </summary>
public static class GrantListEndpoints
{
    internal const string RoutePrefix = "grants.list:";

    private const string ObjectIdName = "objectId";
    private const string DomainIdName = "domainId";
    private const string GranteeTypeName = "granteeRef.type";
    private const string GranteeIdName = "granteeRef.id";
    private const string GrantKindName = "grantKind";
    private const string StateName = "state";
    private const string MineName = "mine";
    private const string ClampedName = "clamped";
    private const int MaxGranteeIdLength = 256;

    private static readonly string[] FilterNames =
        [ObjectIdName, DomainIdName, GranteeTypeName, GranteeIdName, GrantKindName, StateName, MineName, ClampedName];

    /// <summary>Names of earlier grant listings. A silently ignored scoping filter would widen the result, so each is refused.</summary>
    private static readonly string[] RetiredNames =
        ["table", "datasetId", "grantee", "granteeType", "kind", "includeInactive", "includeGroups", "domain"];

    public static IEndpointRouteBuilder MapGrantListEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/grants", ListAsync)
            .WithName("listGrants")
            .WithSummary("The grants the caller may see, projected for the caller's view")
            .RequireAuthorization(GatewayPolicies.ConsentRead)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.AuthzGrantsList);
        return app;
    }

    internal static async Task<IResult> ListAsync(
        HttpContext context,
        [FromServices] IGrantListService service,
        [FromServices] IConsentRepository consents,
        [FromServices] IRateLimiterService? rateLimiter = null,
        [FromServices] IOptions<GovernanceOptions>? governanceOptions = null,
        [FromServices] IOptions<GovernanceTextOptions>? textOptions = null,
        [FromServices] IOptionsMonitor<GatewayOptions>? gatewayOptions = null,
        [FromServices] IUcProvisioningStore? provisioningStore = null,
        [FromServices] TimeProvider? timeProvider = null,
        CancellationToken ct = default)
    {
        if (await ConsentApiEndpoints.EnforceRateLimitAsync(context, rateLimiter, governanceOptions, ConsentApiRateLimitBucket.Reads, ct).ConfigureAwait(false) is { } limited)
        {
            return limited;
        }

        if (!PageRequestBinder.TryBind(context.Request, PagingLimits.Standard, out var page, out var pageProblem, RetiredNames))
        {
            return Denied(context, pageProblem!, "INVALID_QUERY");
        }

        if (!TryParseFilter(context, out var filter, out var filterProblem, out var filterReason))
        {
            return Denied(context, filterProblem!, filterReason);
        }

        TenantId tenant;
        SecurityPrincipalContext security;
        try
        {
            security = context.GetSecurityContext();
            tenant = EndpointSecurity.GetRequestTenant(context);
        }
        catch (GatewaySecurityException)
        {
            return Denied(context, ApiProblems.Forbidden(ApiErrorCodes.TenantUnresolved, "A valid tenant context is required.", context), "TENANT_UNRESOLVED");
        }

        var scope = await service.AuthorizeAsync(BuildCaller(context, security, tenant), filter, ct).ConfigureAwait(false);
        if (scope.Outcome == GrantListOutcome.Forbidden)
        {
            return Denied(context, ApiProblems.Forbidden(httpContext: context), "FORBIDDEN");
        }

        if (scope.Outcome == GrantListOutcome.NotFound)
        {
            return Denied(context, ApiProblems.NotFound(detail: "The requested resource was not found.", httpContext: context), "NOT_FOUND");
        }

        if (!context.TryCreateBinding(RoutePrefix + scope.View, out var binding, out var bindingProblem))
        {
            return Denied(context, bindingProblem!, "BINDING_REJECTED");
        }

        if (!context.TryUnwrapCursor(page.Cursor, binding, out var position, out var cursorProblem))
        {
            return Denied(context, cursorProblem!, "INVALID_CURSOR");
        }

        Guid? after = null;
        if (position is not null)
        {
            if (!Guid.TryParseExact(position, "D", out var afterId))
            {
                return Denied(context, ApiProblems.BadRequest(ApiErrorCodes.InvalidCursor, "The cursor is invalid.", context), "INVALID_CURSOR");
            }

            after = afterId;
        }

        var consentPage = await service.ReadAsync(scope, after, page.Limit, ct).ConfigureAwait(false);
        await Autheris.Application.Governance.ConsentDescriptionLoader.LoadAsync(consents, consentPage.Items, ct).ConfigureAwait(false);

        var descriptionMax = (textOptions?.Value ?? new GovernanceTextOptions()).ConsentDescriptionMaxLength;
        var grantLimits = Autheris.Application.Governance.Grants.IndividualGrantLimitsResolution.GetIndividualGrantLimits(context.RequestServices);
        IReadOnlyDictionary<Guid, GrantProvisioningDto>? provisioning = null;
        if (scope.View == GrantListView.Admin && gatewayOptions is not null)
        {
            provisioning = await ProvisioningEndpoints.LookupAsync(consentPage.Items.ToList(), gatewayOptions.CurrentValue, provisioningStore, grantLimits, ct).ConfigureAwait(false);
        }

        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        var items = new GrantListItem[consentPage.Items.Count];
        for (var i = 0; i < items.Length; i++)
        {
            var consent = consentPage.Items[i];
            GrantProvisioningDto? grantProvisioning = null;
            provisioning?.TryGetValue(consent.Id, out grantProvisioning);
            items[i] = GrantProjection.Project(consent, scope.View, now, descriptionMax, grantProvisioning, grantLimits);
        }

        Record(context, scope.View, "OK", null, items.Length);
        return Results.Ok(new GrantListPage(
            items,
            context.WrapNextCursor(consentPage.NextAfterId?.ToString("D"), binding),
            filter.Mine || scope.View == GrantListView.Self ? scope.GroupsTruncated : null));
    }

    internal static GrantListCaller BuildCaller(HttpContext context, SecurityPrincipalContext security, TenantId tenant)
    {
        var user = context.User;
        var isServicePrincipal = ExternalApiPermissions.IsServicePrincipal(user);
        return new GrantListCaller(
            security,
            tenant,
            isServicePrincipal,
            ExternalApiPermissions.HasAppRole(user, ExternalApiPermissions.ConsentRead),
            user.IsConsentOnly() && !isServicePrincipal && GatewayPolicies.HasAnyRequestRole(context, [GatewayRole.ConsentReviewer]),
            ClusterAdminPolicy.IsCanonicalClusterAdmin(user));
    }

    private static bool TryParseFilter(HttpContext context, out GrantListFilter filter, out IResult? problem, out string reason)
    {
        filter = new GrantListFilter();
        problem = null;
        reason = "INVALID_QUERY";
        var query = context.Request.Query;

        // A filter that is given twice or empty is refused, never reduced to one of its values.
        foreach (var name in FilterNames)
        {
            if (query.TryGetValue(name, out var values) && (values.Count != 1 || string.IsNullOrWhiteSpace(values[0])))
            {
                reason = name == ObjectIdName ? "INVALID_TABLE" : "INVALID_QUERY";
                problem = name == ObjectIdName
                    ? ApiProblems.BadRequest(ApiErrorCodes.InvalidTable, "The objectId filter is malformed.", context)
                    : Invalid(context, name);
                return false;
            }
        }

        TableIdentifier? objectId = null;
        if (query.TryGetValue(ObjectIdName, out var rawObject))
        {
            if (!DatasetId.TryParse(rawObject[0], out var parsedObject))
            {
                reason = "INVALID_TABLE";
                problem = ApiProblems.BadRequest(ApiErrorCodes.InvalidTable, "The objectId filter is malformed.", context);
                return false;
            }

            objectId = parsedObject;
        }

        GranteeType? granteeType = null;
        if (query.TryGetValue(GranteeTypeName, out var rawType))
        {
            if (!EnumWireFormat.TryParse<GranteeType>(rawType[0], out var parsedType))
            {
                reason = "INVALID_GRANTEE_TYPE";
                problem = ApiProblems.BadRequest(ApiErrorCodes.InvalidGranteeType, "Supported values: USER, GROUP, SERVICE_PRINCIPAL.", context);
                return false;
            }

            granteeType = parsedType;
        }

        Guid? domainId = null;
        if (query.TryGetValue(DomainIdName, out var rawDomain))
        {
            if (!Guid.TryParseExact(rawDomain[0], "D", out var parsedDomain))
            {
                problem = Invalid(context, DomainIdName);
                return false;
            }

            domainId = parsedDomain;
        }

        Sid? granteeId = null;
        if (query.TryGetValue(GranteeIdName, out var rawGrantee))
        {
            var value = rawGrantee[0]!;
            if (value.Length > MaxGranteeIdLength || value.Any(char.IsControl))
            {
                problem = Invalid(context, GranteeIdName);
                return false;
            }

            granteeId = new Sid(value);
        }

        PermissionGrantKind? grantKind = null;
        if (query.TryGetValue(GrantKindName, out var rawKind))
        {
            if (!EnumWireFormat.TryParse<PermissionGrantKind>(rawKind[0], out var parsedKind)
                || parsedKind is not (PermissionGrantKind.Data or PermissionGrantKind.Unmask))
            {
                problem = Invalid(context, GrantKindName);
                return false;
            }

            grantKind = parsedKind;
        }

        var state = GrantStateFilter.Active;
        if (query.TryGetValue(StateName, out var rawState) && !EnumWireFormat.TryParse(rawState[0], out state))
        {
            problem = Invalid(context, StateName);
            return false;
        }

        if (!TryParseBool(query, MineName, out var mine))
        {
            problem = Invalid(context, MineName);
            return false;
        }

        if (!TryParseBool(query, ClampedName, out var clamped))
        {
            problem = Invalid(context, ClampedName);
            return false;
        }

        if ((objectId is not null && domainId is not null) || (mine && granteeId is not null))
        {
            problem = ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, "The combination of query parameters is not supported.", context);
            return false;
        }

        filter = new GrantListFilter(objectId, domainId, granteeType, granteeId, grantKind, state, mine, clamped);
        return true;
    }

    private static bool TryParseBool(IQueryCollection query, string name, out bool value)
    {
        value = false;
        return !query.TryGetValue(name, out var raw) || bool.TryParse(raw[0], out value);
    }

    // The detail names the parameter, never the value the caller sent.
    private static IResult Invalid(HttpContext context, string name) =>
        ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, $"The query parameter '{name}' is invalid.", context);

    private static IResult Denied(HttpContext context, IResult result, string reason)
    {
        Record(context, null, "DENIED", reason, null);
        return result;
    }

    /// <summary>
    /// Describes the call for the access audit: the view, the filter names that were present and the result count. Never a grantee,
    /// a description, a cursor or any other value of the request or of a row.
    /// </summary>
    private static void Record(HttpContext context, GrantListView? view, string outcome, string? denialReason, int? count)
    {
        if (context.Features.Get<AuditContext>() is not { } audit)
        {
            return;
        }

        audit.AdditionalDetails["outcome"] = outcome;
        if (view is { } resolved)
        {
            audit.AdditionalDetails["view"] = resolved.ToString();
        }

        audit.AdditionalDetails["filterKeys"] = string.Join(',', FilterNames.Where(n => context.Request.Query.ContainsKey(n)));
        if (count is { } rows)
        {
            audit.Describe(rows: rows);
        }

        if (denialReason is not null)
        {
            audit.Deny(denialReason, AuditEventTypes.AuthzGrantsList);
        }
    }
}
