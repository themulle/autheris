namespace Autheris.Tests.Unit;

using System.Security.Claims;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Model;

/// <summary>Plan and apply calls of an administrator without any group, for tests that are not about the caller.</summary>
internal static class AccessPlanCaller
{
    public static ClaimsPrincipal WithoutGroups(string adminSid) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, adminSid)], "Test"));

    public static Task<AdminPlanAccessResult> PlanAccessAsync(this IAccessPlanningService service, AdminPlanAccessRequest request, string adminSid) =>
        service.PlanAccessAsync(request, adminSid, WithoutGroups(adminSid));

    public static Task<AdminApplyAccessResult> ApplyAccessAsync(this IAccessPlanningService service, AdminApplyAccessRequest request, string adminSid) =>
        service.ApplyAccessAsync(request, adminSid, WithoutGroups(adminSid));
}
