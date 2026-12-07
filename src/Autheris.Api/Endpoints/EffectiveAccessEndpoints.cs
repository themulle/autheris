namespace Autheris.Api.Endpoints;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Extensions;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Paging;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Audit;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

/// <summary>Effective-access report endpoint for a subject across matching catalog objects.</summary>
public static class EffectiveAccessEndpoints
{
    public static IEndpointRouteBuilder MapEffectiveAccessEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/authz/subjects/{subject}/effective-access", GetEffectiveAccessAsync)
            .WithName("AuthzSubjectEffectiveAccess")
            .RequireAuthorization()
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.AuthzEffectiveAccessReport);
        return app;
    }

    private const string RouteId = "authz.effective-access";

    internal static async Task<IResult> GetEffectiveAccessAsync(
        string subject,
        [FromQuery(Name = "object")] string? objectPattern,
        HttpContext context,
        IEffectiveAccessService service,
        CancellationToken ct)
    {
        if (!context.TryCreateBinding(RouteId, out var binding, out var bindingError))
        {
            return bindingError!;
        }

        if (!PageRequestBinder.TryBind(context.Request, PagingLimits.Standard, out var page, out var pageError))
        {
            return pageError!;
        }

        if (!context.TryUnwrapCursor(page.Cursor, binding, out var position, out var cursorError))
        {
            return cursorError!;
        }

        var query = new EffectiveAccessReportQuery(subject, objectPattern, position, page.Limit);
        var result = await service.GetEffectiveAccessAsync(context.GetSecurityContext(), query, ct).ConfigureAwait(false);
        var report = result.Report is { } r ? r with { NextCursor = context.WrapNextCursor(r.NextCursor, binding) } : null;
        return ToResult(result.Outcome, report, context);
    }

    internal static IResult ToResult(EffectiveAccessOutcome outcome, object? payload, HttpContext context) =>
        AuthorizationExplainEndpoints.ToResult((ExplainOutcome)outcome, payload, context);
}
