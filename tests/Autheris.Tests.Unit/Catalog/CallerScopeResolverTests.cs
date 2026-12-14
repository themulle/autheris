namespace Autheris.Tests.Unit.Catalog;

using Autheris.Tests.Common;
using System.Linq;
using System.Security.Claims;
using Autheris.Application.Catalog.Services;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>T-W0-4 (class matrix), T-W0-12, T-W0-13: the one canonical caller-class resolver.</summary>
[Trait("Category", "Security")]
public sealed class CallerScopeResolverTests
{
    [Fact]
    public void Resolve_NoPrincipalOrUnauthenticatedOrNoSid_IsNone()
    {
        CallerScopeResolver.Resolve(null).ShouldBe(CallerScope.None);
        CallerScopeResolver.Resolve(new ClaimsPrincipal(new ClaimsIdentity())).ShouldBe(CallerScope.None);
        CallerScopeResolver.Resolve(Wp0.User("u", ["GatewayAdmin"], authType: "")).ShouldBe(CallerScope.None);
        var noSid = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "GatewayAdmin")], "Bearer"));
        CallerScopeResolver.Resolve(noSid).ShouldBe(CallerScope.None);
    }

    [Theory]
    [InlineData("GatewayAdmin")]
    [InlineData("ClusterAdmin")]
    [InlineData("TenantAdmin")]
    [InlineData("PlatformAdmin")]
    public void Resolve_GatewayAdminAndAliases_IsGlobal(string role)
        => CallerScopeResolver.Resolve(Wp0.User("root", [role])).ShouldBe(CallerScope.Global);

    [Theory]
    [InlineData("x:GatewayAdmin")]
    [InlineData("x:ClusterAdmin")]
    [InlineData("*:GatewayAdmin")]
    public void Resolve_PrefixedAdminRoles_GrantNothing(string role)
        => CallerScopeResolver.Resolve(Wp0.User("u", [role])).ShouldBe(CallerScope.Subject);

    [Fact]
    public void Resolve_ForwardAuthIdentityClaimingGatewayAdmin_IsNotGlobal()
        => CallerScopeResolver.Resolve(Wp0.User("u", ["GatewayAdmin"], authType: "ForwardAuth"))
            .ShouldBe(CallerScope.Subject);

    [Fact]
    public void Resolve_GovernanceAdmin_IsCatalogOwner()
        => CallerScopeResolver.Resolve(Wp0.User("a", ["GovernanceAdmin"])).ShouldBe(CallerScope.CatalogOwner);

    [Fact]
    public void Resolve_PlainUser_IsSubject()
        => CallerScopeResolver.Resolve(Wp0.User("a")).ShouldBe(CallerScope.Subject);

    [Fact]
    public void Resolve_IgnoresRoleStringsOutsideThePrincipal()
    {
        // A RequestContext.Roles list or CallerSecurityContext flag never reaches the resolver: only the principal counts.
        var plain = Wp0.User("a");
        var context = new Autheris.Domain.Model.RequestContext(new Autheris.Domain.Common.Sid("a"), ["GatewayAdmin", "GovernanceAdmin"], null, plain);
        CallerScopeResolver.Resolve(context.User).ShouldBe(CallerScope.Subject);
    }

    [Fact]
    public void ClaimlessAdminDiagnostic_IsThrottledPerPrincipalAndWindow()
    {
        var logger = Substitute.For<ILogger>();
        logger.IsEnabled(Arg.Any<LogLevel>()).Returns(true);
        var admin = Wp0.User("diag-admin-" + System.Guid.NewGuid().ToString("N"), ["GovernanceAdmin"]);
        var plain = Wp0.User("diag-plain-" + System.Guid.NewGuid().ToString("N"));

        long now = 1_000_000_000;
        CallerScopeDiagnostics.ReportIfClaimlessAdmin(logger, admin, CallerScope.None, now);
        CallerScopeDiagnostics.ReportIfClaimlessAdmin(logger, admin, CallerScope.None, now + 10);
        CallerScopeDiagnostics.ReportIfClaimlessAdmin(logger, plain, CallerScope.None, now);
        logger.ReceivedCalls().Count(c => c.GetMethodInfo().Name == "Log").ShouldBe(1);

        // After the window the same principal is reported again.
        CallerScopeDiagnostics.ReportIfClaimlessAdmin(logger, admin, CallerScope.None, now + System.TimeSpan.FromMinutes(11).Ticks);
        logger.ReceivedCalls().Count(c => c.GetMethodInfo().Name == "Log").ShouldBe(2);
    }
}
