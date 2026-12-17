namespace Autheris.Tests.Unit.ConsentRequests;

using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Services;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Authorization;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ConsentDecideDataOwnerTests
{
    private static readonly ConsentDecisionGuard Guard = new(new IdentitySubjectResolver());

    private static async Task<bool> EvaluateAsync(ClaimsPrincipal user)
    {
        var handler = new ExternalSystemRequirementHandler(Guard, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Governance.ConsentRequests.IConsentDecisionDenialRecorder>());
        var requirement = new ExternalSystemRequirement(ExternalSystemOperation.ConsentDecide);
        var ctx = new AuthorizationHandlerContext([requirement], user, resource: null);
        await handler.HandleAsync(ctx);
        return ctx.HasSucceeded;
    }

    [Fact]
    public async Task InteractivePerson_WithoutGovernanceAdminRole_SatisfiesConsentDecidePolicy()
    {
        // Issue #1279: a data owner with no gateway role must pass ConsentDecide policy;
        // actual capacity is checked by ApproverEligibility against the target request.
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-DATA-OWNER-1"),
            new Claim("tenant_id", "tenant-a")
        ], "Bearer");
        var user = new ClaimsPrincipal(identity);

        (await EvaluateAsync(user)).ShouldBeTrue();
    }

    [Fact]
    public async Task InteractivePerson_WithReadOnlyToken_IsDeniedConsentDecidePolicy()
    {
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-DATA-OWNER-2"),
            new Claim("tenant_id", "tenant-a")
        ], "Bearer");
        TokenAccessScope.MarkReadOnly(identity);
        var user = new ClaimsPrincipal(identity);

        (await EvaluateAsync(user)).ShouldBeFalse();
    }

    [Fact]
    public async Task CertificatePrincipal_BlockedByGuard_IsDeniedConsentDecidePolicy()
    {
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.Name, "svc-cert"),
            new Claim("tenant_id", "tenant-a")
        ], "Certificate");
        var user = new ClaimsPrincipal(identity);

        (await EvaluateAsync(user)).ShouldBeFalse();
    }

    [Fact]
    public async Task DelegatedUser_WithExternalDecideScope_IsDeniedConsentDecidePolicy()
    {
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-DATA-OWNER-3"),
            new Claim("tenant_id", "tenant-a"),
            new Claim("scp", ExternalApiPermissions.ConsentDecide)
        ], "Bearer");
        var user = new ClaimsPrincipal(identity);

        (await EvaluateAsync(user)).ShouldBeFalse();
    }
}
