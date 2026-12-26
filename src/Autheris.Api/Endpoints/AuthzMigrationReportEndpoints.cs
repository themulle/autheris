namespace Autheris.Api.Endpoints;

using Autheris.Api.Extensions;
using Autheris.Api.Security;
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
/// and there is no subquery-filter section.
/// </summary>
public static class AuthzMigrationReportEndpoints
{
    public static IEndpointRouteBuilder MapAuthzMigrationReportEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/admin/authz/migration-report", (HttpContext context, IAccessProfileRepository repository, Autheris.Application.Policy.RowFilterValueReport rowFilterValues, CancellationToken ct) =>
                GetAsync(context, repository, rowFilterValues, ct))
            .RequireAuthorization(GatewayPolicies.ItAdmin)
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        return app;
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
