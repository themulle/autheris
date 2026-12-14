namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SecurityContextFactoryTests
{
    [Fact]
    public void UnauthenticatedContext_ReturnsAnonymousContext()
    {
        var httpContext = new DefaultHttpContext();

        var ctx = SecurityContextFactory.CreateFromHttpContext(httpContext);

        ctx.ShouldNotBeNull();
        ctx.IsAuthenticated.ShouldBeFalse();
        ctx.UserSid.Value.ShouldBe("ANONYMOUS");
    }

    [Fact]
    public void AuthenticatedContext_ResolvesCorrectly()
    {
        var httpContext = new DefaultHttpContext();
        var identity = new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-USER1"),
            new Claim(ClaimTypes.Role, "DataViewer")
        }, "Bearer");
        httpContext.User = new ClaimsPrincipal(identity);

        var ctx = SecurityContextFactory.CreateFromHttpContext(httpContext);

        ctx.ShouldNotBeNull();
        ctx.IsAuthenticated.ShouldBeTrue();
        ctx.UserSid.Value.ShouldBe("S-1-5-21-USER1");
        ctx.Roles.ShouldContain("DataViewer");
        ctx.IsGatewayAdmin.ShouldBeFalse();
    }

    [Fact]
    public async Task SecurityContextResolutionMiddleware_SetsTheContextItemKey()
    {
        var httpContext = new DefaultHttpContext();
        var services = new ServiceCollection();
        var monitor = NSubstitute.Substitute.For<Microsoft.Extensions.Options.IOptionsMonitor<Autheris.Domain.Options.GatewayOptions>>();
        monitor.CurrentValue.Returns(new Autheris.Domain.Options.GatewayOptions());
        services.AddSingleton(monitor);
        httpContext.RequestServices = services.BuildServiceProvider();
        var identity = new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-USER2")
        }, "Bearer");
        httpContext.User = new ClaimsPrincipal(identity);

        bool nextInvoked = false;
        RequestDelegate next = (ctx) =>
        {
            nextInvoked = true;
            return Task.CompletedTask;
        };

        var middleware = new SecurityContextResolutionMiddleware(next);
        await middleware.InvokeAsync(httpContext);

        nextInvoked.ShouldBeTrue();
        httpContext.Items.ContainsKey(SecurityPrincipalContext.ItemKey).ShouldBeTrue();
        httpContext.Items[SecurityPrincipalContext.ItemKey].ShouldBeOfType<SecurityPrincipalContext>();
        var secCtx = (SecurityPrincipalContext)httpContext.Items[SecurityPrincipalContext.ItemKey]!;
        secCtx.UserSid.Value.ShouldBe("S-1-5-21-USER2");
    }

    [Fact]
    public void RV_02_AuthenticatedWithoutSid_FailsClosed_NoDisplayNameFallback()
    {
        var httpContext = new DefaultHttpContext();
        httpContext.User = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.Name, "Alice Display Name")
        }, "Bearer", ClaimTypes.Name, ClaimTypes.Role));

        Should.Throw<UnauthorizedAccessException>(() => SecurityContextFactory.CreateFromHttpContext(httpContext));
    }

    [Theory]
    [InlineData("tenant-alpha:ClusterAdmin")]
    [InlineData("tenant-alpha:GatewayAdmin")]
    public void RV_03_PrefixedAdminRoles_AreNotGatewayAdmins(string role)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.User = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-USER9"),
            new Claim(ClaimTypes.Role, role)
        }, "Bearer"));

        SecurityContextFactory.CreateFromHttpContext(httpContext).IsGatewayAdmin.ShouldBeFalse();
        GatewayAdminPolicy.IsGatewayAdmin(httpContext.User).ShouldBeFalse();
    }

    [Fact]
    public void RV_03_ClusterAdminAssertedViaForwardAuth_IsNeverClusterAdmin()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-FORWARD-BOB"),
            new Claim(ClaimTypes.Role, "ClusterAdmin")
        }, GatewayAdminPolicy.ForwardAuthScheme));

        GatewayAdminPolicy.IsGatewayAdmin(principal).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-AUTH-BG")]
    [InlineData("X-Break-Glass-Justification")]
    [InlineData("X-Justification")]
    public void BreakGlass_headers_ignored(string headerName)
    {
        const string Marker = "marker-justification-value";
        var httpContext = new DefaultHttpContext();
        httpContext.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "S-1-5-21-USER1")], "Bearer"));
        httpContext.Request.Headers[headerName] = Marker;

        var ctx = SecurityContextFactory.CreateFromHttpContext(httpContext);

        ctx.IsAuthenticated.ShouldBeTrue();
        typeof(Autheris.Domain.Security.SecurityPrincipalContext).GetProperties()
            .ShouldNotContain(p => p.Name.Contains("Justification", StringComparison.OrdinalIgnoreCase));
        typeof(SecurityContextFactory).GetFields().ShouldNotContain(f => f.Name.Contains("Justification", StringComparison.OrdinalIgnoreCase));
        foreach (var property in ctx.GetType().GetProperties().Where(p => p.PropertyType == typeof(string)))
        {
            (property.GetValue(ctx) as string).ShouldNotBe(Marker);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Http_context_security_context_matches_FromPrincipal()
    {
        var raw = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("sub", "S-1-5-21-USER1"),
            new Claim("groups", "S-1-5-21-GROUP1"),
            new Claim(ClaimTypes.Role, "DataViewer")
        ], "Bearer"));
        var principal = Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(raw);

        var httpContext = new DefaultHttpContext { User = principal };
        var fromHttp = SecurityContextFactory.CreateFromHttpContext(httpContext);
        var direct = Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(principal);

        fromHttp.UserSid.ShouldBe(direct.UserSid);
        fromHttp.GroupResolutionStatus.ShouldBe(Autheris.Domain.Identity.GroupResolutionStatus.Complete);
        fromHttp.GroupResolutionStatus.ShouldBe(direct.GroupResolutionStatus);
        fromHttp.GroupSids.ShouldBe(direct.GroupSids);
        fromHttp.Principal.ShouldBeSameAs(principal);
        fromHttp.Claims.ShouldNotBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Http_context_without_pipeline_marker_stays_degraded()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("sub", "S-1-5-21-USER1"),
            new Claim("groups", "S-1-5-21-GROUP1")
        ], "Bearer"));

        var httpContext = new DefaultHttpContext { User = principal };
        var fromHttp = SecurityContextFactory.CreateFromHttpContext(httpContext);

        fromHttp.GroupResolutionStatus.ShouldBe(Autheris.Domain.Identity.GroupResolutionStatus.Degraded);
        fromHttp.Principal.ShouldBeSameAs(principal);
        fromHttp.Claims.ShouldNotBeNull();
    }
}
