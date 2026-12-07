namespace Autheris.Api.Endpoints;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Support;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Middleware;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Audit;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

/// <summary>Response body for the active grants listing endpoint.</summary>
public sealed record GrantsListResponse(System.Collections.Generic.IReadOnlyList<GrantRecordView> Grants, bool Truncated, string? DatasetId = null);

/// <summary>Explain and grants listing; every call is audited by the service, denied ones included.</summary>
public static class AuthorizationExplainEndpoints
{
    public static IEndpointRouteBuilder MapAuthorizationExplainEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/v1/authz/explain", ExplainAsync).WithName("AuthzExplain").RequireAuthorization()
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.AuthzExplain);
        app.MapGet("/api/v1/authz/objects/{datasetId}/grants", ListGrantsAsync).WithName("AuthzListGrants").RequireAuthorization()
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.AuthzGrantsList);
        return app;
    }

    internal static async Task<IResult> ExplainAsync(ExplainRequest? request, HttpContext context, IAccessExplanationService service, CancellationToken ct)
    {
        if (request is null)
        {
            return ToResult(ExplainOutcome.BadRequest, null, context);
        }

        var result = await service.ExplainAsync(context.GetSecurityContext(), request, ct).ConfigureAwait(false);
        return ToResult(result.Outcome, result.Explanation, context);
    }

    internal static async Task<IResult> ListGrantsAsync(string datasetId, HttpContext context, IAccessExplanationService service, CancellationToken ct)
    {
        var result = await service.ListGrantsAsync(context.GetSecurityContext(), datasetId, ct).ConfigureAwait(false);
        var canonicalId = Autheris.Domain.Common.DatasetId.TryParse(datasetId, out var parsedId) ? Autheris.Domain.Common.DatasetId.Format(parsedId) : null;
        var payload = result.Grants is null ? null : new GrantsListResponse(result.Grants, result.Truncated, canonicalId);
        return ToResult(result.Outcome, payload, context);
    }

    // Foreign-tenant, hidden and unknown objects share one body (no existence oracle).
    internal static IResult ToResult(ExplainOutcome outcome, object? payload, HttpContext context) => outcome switch
    {
        ExplainOutcome.Ok => Results.Ok(payload),
        ExplainOutcome.BadRequest => SafeErrorResults.BadRequest(ApiErrorCodes.BadRequest, "The request is missing or contains invalid fields.", context),
        ExplainOutcome.Forbidden => SafeErrorResults.Problem(StatusCodes.Status403Forbidden, ApiErrorCodes.CrossTenantAccessForbidden, "The caller may not explain access for this subject.", context),
        _ => SafeErrorResults.Problem(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The requested resource was not found.", context)
    };
}
