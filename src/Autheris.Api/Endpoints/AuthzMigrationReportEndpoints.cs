namespace Autheris.Api.Endpoints;

using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// Control-plane report of what the authorization migration revoked or deactivated: consents of role grantees and access-profile
/// assignments, and the stored row filter values that do not fit the type of their column (each denies its table), for the GatewayAdmin only. Relationship tuples are not exported (none were ever deployed)
/// and there is no subquery-filter section. With <c>section=class-reads</c> the route returns the paged report of the tables that their protection
/// class opens and of who reads them by it (<see cref="ProtectionClassReadReport"/>), for administrators and security auditors.
/// </summary>
public static class AuthzMigrationReportEndpoints
{
    private const string ClassReadsSection = "class-reads";

    public static IEndpointRouteBuilder MapAuthzMigrationReportEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/admin/authz/migration-report", (HttpContext context, IAccessProfileRepository repository, Autheris.Application.Policy.RowFilterValueReport rowFilterValues, ProtectionClassReadReport classReads, string? section, int? days, CancellationToken ct) =>
                section is null ? GetAsync(context, repository, rowFilterValues, ct) : GetSectionAsync(context, classReads, section, days, ct))
            .RequireAuthorization(GatewayPolicies.ProfileRead)
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        return app;
    }

    /// <summary>The class read report. Which tables it names depends on the caller: only an administrator view covers the whole catalog.</summary>
    internal static async Task<IResult> GetSectionAsync(HttpContext context, ProtectionClassReadReport classReads, string section, int? days, CancellationToken ct)
    {
        var caller = context.GetSecurityContext();
        if (!ControlPlanePrivileges.IsGovernanceAdministrator(caller) && !ControlPlanePrivileges.IsSecurityAuditor(caller))
        {
            return ApiProblems.Forbidden(httpContext: context);
        }

        if (section != ClassReadsSection)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, $"The query parameter 'section' must be '{ClassReadsSection}'.", context);
        }

        if (days is < 1 or > ProtectionClassReadReport.MaxDays)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, $"The query parameter 'days' must be between 1 and {ProtectionClassReadReport.MaxDays}.", context);
        }

        if (!InMemoryListPaging.TryRead(context, "authz.class-reads", out var paging, out var problem))
        {
            return problem!;
        }

        var report = await classReads.ReadAsync(
            new CatalogCaller(context.User, CatalogChannel.Rest), days ?? ProtectionClassReadReport.DefaultDays, paging.Position, paging.Page.Limit, ct).ConfigureAwait(false);
        return Results.Ok(report with { NextCursor = paging.NextCursor(report.NextCursor) });
    }

    internal static async Task<IResult> GetAsync(
        HttpContext context, IAccessProfileRepository repository, Autheris.Application.Policy.RowFilterValueReport rowFilterValues, CancellationToken ct)
    {
        if (!Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(context.User))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var assignments = await repository.GetDeactivatedAssignmentsAsync(ct).ConfigureAwait(false);
        var revokedRowFilterConsents = await repository.GetRevokedRowFilterConsentsAsync(ct).ConfigureAwait(false);
        var misfits = await rowFilterValues.ReadAsync(ct).ConfigureAwait(false);
        return Results.Ok(new
        {
            deactivatedProfileAssignments = assignments,
            revokedRowFilterConsents,
            rowFilterValuesThatDoNotFit = misfits.Items.Select(static m => new { source = m.Source.ToWire(), id = m.Id, table = m.Table, column = m.Column }),
            rowFilterValuesTruncated = misfits.Truncated
        });
    }
}
