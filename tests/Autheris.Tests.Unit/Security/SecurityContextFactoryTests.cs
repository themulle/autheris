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
        // DT-A-3/DT-A-4: an anonymous context has no tenant (never a default); reading it fails closed.
        ctx.ResolvedTenant.ShouldBeNull();
        Should.Throw<Autheris.Domain.Exceptions.TenantUnresolvedException>(() => ctx.TenantId);
    }

    [Fact]
    public void AuthenticatedContext_WithTenantClaim_ResolvesCorrectly()
    {
        var httpContext = new DefaultHttpContext();
        var identity = new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-USER1"),
            new Claim("tenant_id", "tenant-alpha"),
            new Claim(ClaimTypes.Role, "DataViewer")
        }, "Bearer");
        httpContext.User = new ClaimsPrincipal(identity);

        var ctx = SecurityContextFactory.CreateFromHttpContext(httpContext);

        ctx.ShouldNotBeNull();
        ctx.IsAuthenticated.ShouldBeTrue();
        ctx.UserSid.Value.ShouldBe("S-1-5-21-USER1");
        ctx.TenantId.Value.ShouldBe("tenant-alpha");
        ctx.TenantRoles.ShouldContain("DataViewer");
        ctx.IsClusterAdmin.ShouldBeFalse();
    }

    [Fact]
    public void CrossTenantHeader_MatchingClaim_Succeeds()
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers["X-Tenant-ID"] = "tenant-alpha";
        var identity = new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-USER1"),
            new Claim("tenant_id", "tenant-alpha"),
            new Claim(ClaimTypes.Role, "GatewayAdmin")
        }, "Bearer");
        httpContext.User = new ClaimsPrincipal(identity);

        var ctx = SecurityContextFactory.CreateFromHttpContext(httpContext);

        ctx.TenantId.Value.ShouldBe("tenant-alpha");
        ctx.TenantRoles.ShouldContain("GatewayAdmin");
    }

    [Fact]
    public void CrossTenantHeader_MismatchingClaim_NonClusterAdmin_ThrowsSecurityException()
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers["X-Tenant-ID"] = "tenant-beta";
        var identity = new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-USER1"),
            new Claim("tenant_id", "tenant-alpha"),
            new Claim(ClaimTypes.Role, "GatewayAdmin") // Tenant admin cannot cross tenant boundaries
        }, "Bearer");
        httpContext.User = new ClaimsPrincipal(identity);

        var ex = Should.Throw<SecurityException>(() => SecurityContextFactory.CreateFromHttpContext(httpContext));
        ex.Message.ShouldContain("Cross-tenant access forbidden");
    }

    [Fact]
    public void CrossTenantHeader_MismatchingClaim_ClusterAdmin_Allowed()
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers["X-Tenant-ID"] = "tenant-beta";
        var identity = new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-ADMIN"),
            new Claim("tenant_id", "tenant-alpha"),
            new Claim(ClaimTypes.Role, "ClusterAdmin")
        }, "Bearer");
        httpContext.User = new ClaimsPrincipal(identity);

        var ctx = SecurityContextFactory.CreateFromHttpContext(httpContext);

        ctx.TenantId.Value.ShouldBe("tenant-beta");
        ctx.IsClusterAdmin.ShouldBeTrue();
    }

    [Fact]
    public void ForwardAuth_ClusterAdminRole_IgnoredInClusterScope()
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers["X-Tenant-ID"] = "tenant-beta";
        // User authenticated via ForwardAuth claims ClusterAdmin in header
        var identity = new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-FORWARD-USER"),
            new Claim("tenant_id", "tenant-alpha"),
            new Claim(ClaimTypes.Role, "ClusterAdmin")
        }, "ForwardAuth");
        httpContext.User = new ClaimsPrincipal(identity);

        // SecurityContextFactory drops ClusterAdmin when scheme is ForwardAuth
        var ex = Should.Throw<SecurityException>(() => SecurityContextFactory.CreateFromHttpContext(httpContext));
        ex.Message.ShouldContain("Cross-tenant access forbidden");
    }

    [Fact]
    public async Task SecurityContextResolutionMiddleware_SetsBothContextItemKeys()
    {
        var httpContext = new DefaultHttpContext();
        var services = new ServiceCollection();
        var monitor = NSubstitute.Substitute.For<Microsoft.Extensions.Options.IOptionsMonitor<Autheris.Domain.Options.GatewayOptions>>();
        monitor.CurrentValue.Returns(new Autheris.Domain.Options.GatewayOptions());
        services.AddSingleton(monitor);
        httpContext.RequestServices = services.BuildServiceProvider();
        var identity = new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-USER2"),
            new Claim("tenant_id", "tenant-gamma")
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
        secCtx.TenantId.Value.ShouldBe("tenant-gamma");

        httpContext.Items.ContainsKey(SecurityPrincipalContext.TenantIdItemKey).ShouldBeTrue();
        var legacyTenant = (TenantId)httpContext.Items[SecurityPrincipalContext.TenantIdItemKey]!;
        legacyTenant.Value.ShouldBe("tenant-gamma");
    }

    [Fact]
    public void RV_02_AuthenticatedWithoutSid_FailsClosed_NoDisplayNameFallback()
    {
        var httpContext = new DefaultHttpContext();
        httpContext.User = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.Name, "Alice Display Name"),
            new Claim("tenant_id", "tenant-alpha")
        }, "Bearer", ClaimTypes.Name, ClaimTypes.Role));

        Should.Throw<UnauthorizedAccessException>(() => SecurityContextFactory.CreateFromHttpContext(httpContext));
    }

    [Theory]
    [InlineData("GatewayAdmin")]
    [InlineData("PlatformAdmin")]
    [InlineData("tenant-alpha:ClusterAdmin")]
    public void RV_03_AdminAliasesAndPrefixedRoles_AreNotClusterAdmins(string role)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers["X-Tenant-ID"] = "tenant-beta";
        httpContext.User = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-USER9"),
            new Claim("tenant_id", "tenant-alpha"),
            new Claim(ClaimTypes.Role, role)
        }, "Bearer"));

        Should.Throw<SecurityException>(() => SecurityContextFactory.CreateFromHttpContext(httpContext));
        ClusterAdminPolicy.IsCanonicalClusterAdmin(httpContext.User).ShouldBeFalse();
    }

    [Fact]
    public void RV_03_ClusterAdminAssertedViaForwardAuth_IsNeverClusterAdmin()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim("sub", "S-1-5-21-FORWARD-BOB"),
            new Claim(ClaimTypes.Role, "ClusterAdmin")
        }, ClusterAdminPolicy.ForwardAuthScheme));

        ClusterAdminPolicy.IsCanonicalClusterAdmin(principal).ShouldBeFalse();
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
            [new Claim("sub", "S-1-5-21-USER1"), new Claim("tenant_id", "tenant-alpha")], "Bearer"));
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
            new Claim("tenant_id", "tenant-alpha"),
            new Claim("groups", "S-1-5-21-GROUP1"),
            new Claim(ClaimTypes.Role, "DataViewer")
        ], "Bearer"));
        var principal = Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(raw);

        var httpContext = new DefaultHttpContext { User = principal };
        var fromHttp = SecurityContextFactory.CreateFromHttpContext(httpContext);
        var direct = Autheris.Domain.Security.SecurityPrincipalContext.FromPrincipal(principal);

        fromHttp.UserSid.ShouldBe(direct.UserSid);
        fromHttp.ResolvedTenant.ShouldBe(direct.ResolvedTenant);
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
            new Claim("tenant_id", "tenant-alpha"),
            new Claim("groups", "S-1-5-21-GROUP1")
        ], "Bearer"));

        var httpContext = new DefaultHttpContext { User = principal };
        var fromHttp = SecurityContextFactory.CreateFromHttpContext(httpContext);

        fromHttp.GroupResolutionStatus.ShouldBe(Autheris.Domain.Identity.GroupResolutionStatus.Degraded);
        fromHttp.Principal.ShouldBeSameAs(principal);
        fromHttp.Claims.ShouldNotBeNull();
    }

    private static DefaultHttpContext HttpWith(string role, string? claimTenant, params string[] headerValues)
    {
        var httpContext = new DefaultHttpContext();
        if (headerValues.Length > 0)
        {
            httpContext.Request.Headers["X-Tenant-ID"] = new Microsoft.Extensions.Primitives.StringValues(headerValues);
        }

        var claims = new List<Claim> { new("sub", "S-1-5-21-HDR"), new(ClaimTypes.Role, role) };
        if (claimTenant is not null)
        {
            claims.Add(new Claim("tenant_id", claimTenant));
        }

        httpContext.User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
        return httpContext;
    }

    [Fact]
    public void NonClusterAdmin_ForeignHeader_Throws()
    {
        // SEC-1625-05
        var http = HttpWith("TenantAdmin", "tenant-alpha", "tenant-beta");

        var ex = Should.Throw<CrossTenantHeaderException>(() => SecurityContextFactory.CreateFromHttpContext(http));

        ex.Reason.ShouldBe(TenantHeaderDenialReason.Differs);
        ex.HomeTenant!.Value.Value.ShouldBe("tenant-alpha");
        ex.Message.ShouldNotContain("tenant-beta");
    }

    [Fact]
    public void NonClusterAdmin_OwnTenantHeader_IsNoOp()
    {
        // SEC-1625-06
        var ctx = SecurityContextFactory.CreateFromHttpContext(HttpWith("TenantAdmin", "tenant-alpha", "tenant-alpha"));

        ctx.TenantId.Value.ShouldBe("tenant-alpha");
        ctx.TenantSelectedByHeader.ShouldBeFalse();
        ctx.TenantHeaderSupplied.ShouldBeTrue();
    }

    [Fact]
    public void OwnTenantHeader_DifferentCase_KeepsClaimSpelling()
    {
        // SEC-1625-06
        var ctx = SecurityContextFactory.CreateFromHttpContext(HttpWith("TenantAdmin", "tenant-alpha", "TENANT-Alpha"));

        ctx.TenantId.Value.ShouldBe("tenant-alpha");
        ctx.TenantSelectedByHeader.ShouldBeFalse();
    }

    [Fact]
    public void ClusterAdmin_ReservedHeader_Is400NotException()
    {
        // SEC-1625-03: the factory refuses with the argument exception the middleware answers as 400 INVALID_TENANT_ID; never the claim tenant.
        Should.Throw<InvalidTenantHeaderException>(() =>
            SecurityContextFactory.CreateFromHttpContext(HttpWith("ClusterAdmin", "tenant-alpha", "_platform")));
        typeof(InvalidTenantHeaderException).BaseType.ShouldBe(typeof(ArgumentException));
    }

    [Theory]
    [InlineData("bad id!")]
    [InlineData("a,b")]
    [InlineData("../x")]
    public void ClusterAdmin_InvalidHeader_Is400NotException(string header)
    {
        // SEC-1625-03
        Should.Throw<InvalidTenantHeaderException>(() =>
            SecurityContextFactory.CreateFromHttpContext(HttpWith("ClusterAdmin", "tenant-alpha", header)));
    }

    [Fact]
    public void MultiValueHeader_IsRejected()
    {
        // SEC-1625-04: no comma-joined value, no first-wins
        Should.Throw<InvalidTenantHeaderException>(() =>
            SecurityContextFactory.CreateFromHttpContext(HttpWith("ClusterAdmin", "tenant-alpha", "tenant-beta", "tenant-gamma")));

        var denied = Should.Throw<CrossTenantHeaderException>(() =>
            SecurityContextFactory.CreateFromHttpContext(HttpWith("TenantAdmin", "tenant-alpha", "tenant-alpha", "tenant-alpha")));
        denied.Reason.ShouldBe(TenantHeaderDenialReason.MultiValue);
    }

    [Fact]
    public void OverlongOrWhitespaceHeader_IsRejected()
    {
        // SEC-1625-04
        Should.Throw<InvalidTenantHeaderException>(() =>
            SecurityContextFactory.CreateFromHttpContext(HttpWith("ClusterAdmin", "tenant-alpha", new string('a', 65))));
        Should.Throw<InvalidTenantHeaderException>(() =>
            SecurityContextFactory.CreateFromHttpContext(HttpWith("ClusterAdmin", "tenant-alpha", "tenant beta")));
        Should.Throw<InvalidTenantHeaderException>(() =>
            SecurityContextFactory.CreateFromHttpContext(HttpWith("ClusterAdmin", "tenant-alpha", "tenant\u0001beta")));

        var invalid = Should.Throw<CrossTenantHeaderException>(() =>
            SecurityContextFactory.CreateFromHttpContext(HttpWith("TenantAdmin", "tenant-alpha", new string('a', 65))));
        invalid.Reason.ShouldBe(TenantHeaderDenialReason.Invalid);

        // a whitespace-only header is absent
        var absent = SecurityContextFactory.CreateFromHttpContext(HttpWith("ClusterAdmin", "tenant-alpha", "   "));
        absent.TenantId.Value.ShouldBe("tenant-alpha");
        absent.TenantSelectedByHeader.ShouldBeFalse();
    }

    [Fact]
    public void HomeTenant_SetFromClaim()
    {
        // SEC-1625-09
        var overridden = SecurityContextFactory.CreateFromHttpContext(HttpWith("ClusterAdmin", "tenant-alpha", "tenant-beta"));
        overridden.TenantId.Value.ShouldBe("tenant-beta");
        overridden.TenantSelectedByHeader.ShouldBeTrue();
        overridden.HomeTenant!.Value.Value.ShouldBe("tenant-alpha");

        var plain = SecurityContextFactory.CreateFromHttpContext(HttpWith("TenantAdmin", "tenant-alpha"));
        plain.HomeTenant!.Value.Value.ShouldBe("tenant-alpha");
    }
}
