using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Domain.Common;
using Autheris.Infrastructure.Persistence;
using Microsoft.AspNetCore.Http;

namespace Autheris.Tests.Unit.AccessProfiles;

/// <summary>Calls the decision handler for the single assignment of a profile with a JSON action body.</summary>
internal static class ProfileAssignmentDecisionCalls
{
    public static async Task<(int StatusCode, string Body)> DecideAsync(
        HttpContext context, InMemoryAccessProfileRepository repo, TenantId tenant, string profileId, string action)
    {
        var id = (await repo.GetProfileAsync(tenant, profileId))!.Assignments.Single().Id;
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes($$"""{"action":"{{action}}"}"""));
        context.Request.ContentType = "application/json";
        context.Features.Set(new Autheris.Domain.Audit.AuditContext());
        await (await GovernanceEndpoints.DecideProfileAssignmentAsync(context, profileId, id, repo, CancellationToken.None)).ExecuteAsync(context);
        context.Response.Body.Position = 0;
        using var reader = new StreamReader(context.Response.Body, Encoding.UTF8, leaveOpen: true);
        return (context.Response.StatusCode, await reader.ReadToEndAsync());
    }
}
