namespace Autheris.Tests.Unit.Security.SingleDomain;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;
using AuthenticationOptions = Autheris.Domain.Options.AuthenticationOptions;

/// <summary>
/// Single governance domain role model: GatewayAdmin is the one IT administration role and the legacy names TenantAdmin, PlatformAdmin
/// and ClusterAdmin are aliases of it. Prefixed role values (formerly tenant-scoped) grant nothing, GatewayAdmin implies no governance or
/// explicit-only role, ForwardAuth never yields GatewayAdmin, and the Entra <c>tid</c> claim is no authorization input.
/// </summary>
[Trait("Category", "Security")]
public sealed class SingleDomainRoleSecurityTests
{
    private const string UserSid = "S-1-5-21-1851-3-3-1001";

    private static readonly GatewayRole[] NotImpliedByGatewayAdmin =
    [
        GatewayRole.GovernanceAdmin,
        GatewayRole.FilterAdmin,
        GatewayRole.FilterSync,
        GatewayRole.CallerAttributeApprover,
        GatewayRole.CallerAttributeInspector,
        GatewayRole.DataProductAdmin,
        GatewayRole.DataProductSync,
        GatewayRole.DeputySync,
        GatewayRole.ConsentReviewer,
    ];

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("GatewayAdmin")]
    [InlineData("TenantAdmin")]
    [InlineData("PlatformAdmin")]
    [InlineData("ClusterAdmin")]
    public void GatewayRole_LegacyAliases_MapToGatewayAdmin_PrefixedRolesGrantNothing(string alias)
    {
        GatewayRoleExtensions.TryParseGlobalRole(alias, out var parsed).ShouldBeTrue();
        parsed.ShouldBe(GatewayRole.GatewayAdmin);
        GatewayRoleExtensions.CanonicalName(alias).ShouldBe(nameof(GatewayRole.GatewayAdmin));

        var admin = Bearer(RoleClaim(alias));
        var evaluator = new GatewayRoleEvaluator();
        GatewayAdminPolicy.IsGatewayAdmin(admin).ShouldBeTrue();
        evaluator.HasRole(admin, GatewayRole.GatewayAdmin).ShouldBeTrue();
        evaluator.HasExactRole(admin, nameof(GatewayRole.GatewayAdmin)).ShouldBeTrue();
        evaluator.GetEffectiveRoles(admin).Single().ShouldBe(GatewayRole.GatewayAdmin);
        var context = SecurityPrincipalContext.FromPrincipal(admin);
        context.IsGatewayAdmin.ShouldBeTrue();
        context.Roles.ShouldContain(nameof(GatewayRole.GatewayAdmin));

        // The same alias behind any prefix is a formerly tenant-scoped value and grants nothing.
        foreach (var prefixed in new[] { "contoso:" + alias, "x:" + alias, "*:" + alias, ":" + alias, " contoso : " + alias })
        {
            AssertGrantsNothing(prefixed);
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("x:GatewayAdmin")]
    [InlineData("X:GATEWAYADMIN")]
    [InlineData("contoso:ClusterAdmin")]
    [InlineData("_platform:PlatformAdmin")]
    [InlineData("*:TenantAdmin")]
    [InlineData(":GatewayAdmin")]
    [InlineData("x:GovernanceAdmin")]
    [InlineData("x:SecurityAuditor")]
    [InlineData("x:SchemaPublisher")]
    [InlineData("x:Consumer")]
    [InlineData("x:FilterAdmin")]
    [InlineData("x:CallerAttributeApprover")]
    [InlineData("x:DataProductAdmin")]
    [InlineData("x:DeputySync")]
    [InlineData("x:ConsentReviewer")]
    [InlineData("a:b:GatewayAdmin")]
    public void PrefixedRole_GrantsNothing(string prefixedRole) => AssertGrantsNothing(prefixedRole);

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("GatewayAdmin")]
    [InlineData("ClusterAdmin")]
    [InlineData("TenantAdmin")]
    [InlineData("PlatformAdmin")]
    public void GatewayAdmin_DoesNotImplyGovernanceOrExplicitRoles(string adminRoleValue)
    {
        var admin = Bearer(RoleClaim(adminRoleValue));
        var evaluator = new GatewayRoleEvaluator();
        var context = SecurityPrincipalContext.FromPrincipal(admin);
        context.IsGatewayAdmin.ShouldBeTrue("precondition: the value is an accepted administrator role");

        foreach (var role in NotImpliedByGatewayAdmin)
        {
            GatewayRole.GatewayAdmin.Implies(role).ShouldBeFalse(role.ToString());
            evaluator.HasRole(admin, role).ShouldBeFalse(role.ToString());
            evaluator.HasRole(admin, role.ToString()).ShouldBeFalse(role.ToString());
            evaluator.HasExactRole(admin, role.ToString()).ShouldBeFalse(role.ToString());
            GatewayRoleEvaluator.HasTenantBoundRole(admin, role.ToString()).ShouldBeFalse(role.ToString());
            context.HasRole(role).ShouldBeFalse(role.ToString());
            context.HasRole(role.ToString()).ShouldBeFalse(role.ToString());
        }

        evaluator.HasGovernanceAdminRole(admin).ShouldBeFalse();
        evaluator.HasAnyRole(admin, NotImpliedByGatewayAdmin).ShouldBeFalse();
        context.HasAnyRole(NotImpliedByGatewayAdmin).ShouldBeFalse();

        // What GatewayAdmin does imply stays implied.
        evaluator.HasRole(admin, GatewayRole.SecurityAuditor).ShouldBeTrue();
        evaluator.HasRole(admin, GatewayRole.Consumer).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ForwardAuth_NeverAcceptsGatewayAdmin()
    {
        // Every admin name and alias in any casing, even when an operator lists them in AllowedRoles.
        string[] adminValues = ["GatewayAdmin", "ClusterAdmin", "TenantAdmin", "PlatformAdmin", "gatewayadmin", "CLUSTERADMIN", "GovernanceAdmin"];
        foreach (var value in adminValues)
        {
            ForwardAuthAuthenticationHandler.IsHeaderForbiddenRole(value).ShouldBeTrue(value);
        }

        var forward = new ForwardAuthOptions
        {
            Enabled = true,
            TrustedProxies = ["10.0.0.1"],
            AllowedRoles = ["Analyst", "GatewayAdmin", "ClusterAdmin", "TenantAdmin", "PlatformAdmin", "GovernanceAdmin"],
        };

        var result = await AuthenticateForwardAuthAsync(forward, "alice", string.Join(",", adminValues.Append("Analyst")));

        result.Succeeded.ShouldBeTrue();
        var principal = result.Principal!;
        principal.FindAll(ClaimTypes.Role).Select(c => c.Value).ShouldBe(["Analyst"]);
        GatewayAdminPolicy.IsGatewayAdmin(principal).ShouldBeFalse();
        new GatewayRoleEvaluator().HasRole(principal, GatewayRole.GatewayAdmin).ShouldBeFalse();
        SecurityPrincipalContext.FromPrincipal(principal).IsGatewayAdmin.ShouldBeFalse();

        // A ForwardAuth identity that carries an admin role claim by any other means is still never an administrator.
        foreach (var value in new[] { "GatewayAdmin", "ClusterAdmin", "TenantAdmin", "PlatformAdmin" })
        {
            var forwarded = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim(ClaimTypes.Name, "bob"), IdentityClaimIssuers.CreatePrimarySidClaim(UserSid), RoleClaim(value)],
                GatewayAdminPolicy.ForwardAuthScheme));
            var evaluator = new GatewayRoleEvaluator();
            GatewayAdminPolicy.IsGatewayAdmin(forwarded).ShouldBeFalse(value);
            evaluator.HasRole(forwarded, GatewayRole.GatewayAdmin).ShouldBeFalse(value);
            evaluator.HasExactRole(forwarded, nameof(GatewayRole.GatewayAdmin)).ShouldBeFalse(value);
            evaluator.GetEffectiveRoles(forwarded).ShouldNotContain(GatewayRole.GatewayAdmin);
            SecurityPrincipalContext.FromPrincipal(forwarded, GatewayAdminPolicy.ForwardAuthScheme).IsGatewayAdmin.ShouldBeFalse(value);
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("GatewayAdmin")]
    [InlineData("ClusterAdmin")]
    [InlineData("Consumer")]
    [InlineData("SchemaPublisher")]
    [InlineData("x:GatewayAdmin")]
    public void TidClaim_DoesNotAffectAuthorization(string role)
    {
        var withoutTid = Bearer(RoleClaim(role));
        var variants = new[]
        {
            Bearer(RoleClaim(role), new Claim("tid", "72f988bf-86f1-41af-91ab-2d7cd011db47")),
            Bearer(RoleClaim(role), new Claim("tid", "11111111-2222-3333-4444-555555555555")),
            Bearer(RoleClaim(role), new Claim("http://schemas.microsoft.com/identity/claims/tenantid", "contoso")),
            Bearer(RoleClaim(role), new Claim("tid", "_platform"), new Claim("tenant_id", "*")),
        };

        var evaluator = new GatewayRoleEvaluator();
        var baseline = Snapshot(withoutTid, evaluator);
        foreach (var variant in variants)
        {
            var snapshot = Snapshot(variant, evaluator);
            snapshot.IsGatewayAdmin.ShouldBe(baseline.IsGatewayAdmin);
            snapshot.ContextIsGatewayAdmin.ShouldBe(baseline.ContextIsGatewayAdmin);
            snapshot.EffectiveRoles.ShouldBe(baseline.EffectiveRoles, ignoreOrder: true);
            snapshot.ContextRoles.ShouldBe(baseline.ContextRoles, ignoreOrder: true);
            snapshot.HeldRoles.ShouldBe(baseline.HeldRoles, ignoreOrder: true);
            snapshot.UserSid.ShouldBe(baseline.UserSid);
            snapshot.AllUserSids.ShouldBe(baseline.AllUserSids, ignoreOrder: true);
            snapshot.RevocationKeys.ShouldBe(baseline.RevocationKeys, ignoreOrder: true);
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("https://login.microsoftonline.com/common/v2.0")]
    [InlineData("https://login.microsoftonline.com/organizations/v2.0")]
    [InlineData("https://login.microsoftonline.com/consumers/v2.0")]
    [InlineData("https://login.microsoftonline.com/common")]
    [InlineData("https://login.microsoftonline.com/v2.0")]
    [InlineData("https://login.microsoftonline.com/")]
    [InlineData("https://sts.windows.net/")]
    [InlineData("https://login.microsoftonline.com/{tenantid}/v2.0")]
    [InlineData("https://login.microsoftonline.com/*/v2.0")]
    [InlineData("https://idp.example.com/organizations")]
    public void RealmIssuerValidation_Unchanged_RejectsMultiTenantAuthorities(string issuer)
    {
        SidFormat.IsTenantBoundEntraIssuer(issuer).ShouldBeFalse();

        var realm = new IdentityRealm("workforce", IdentityRealmKind.EntraWorkforce, issuers: [issuer]);
        SidFormat.HasTenantBoundEntraIssuers(realm).ShouldBeFalse();

        // A realm that mixes a pinned directory with a multi-tenant authority is not pinned either.
        var mixed = new IdentityRealm(
            "workforce",
            IdentityRealmKind.EntraWorkforce,
            issuers: ["https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", issuer]);
        SidFormat.HasTenantBoundEntraIssuers(mixed).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RealmIssuerValidation_PinnedDirectory_StillAccepted_AndTokenDirectoryMustMatch()
    {
        const string Directory = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        const string Issuer = "https://login.microsoftonline.com/" + Directory + "/v2.0";
        SidFormat.IsTenantBoundEntraIssuer(Issuer).ShouldBeTrue();

        var realm = new IdentityRealm("workforce", IdentityRealmKind.EntraWorkforce, issuers: [Issuer]);
        SidFormat.HasTenantBoundEntraIssuers(realm, Issuer, Directory).ShouldBeTrue();
        SidFormat.HasTenantBoundEntraIssuers(realm, Issuer, "11111111-2222-3333-4444-555555555555").ShouldBeFalse();
        SidFormat.HasTenantBoundEntraIssuers(realm, "https://login.microsoftonline.com/common/v2.0", Directory).ShouldBeFalse();
    }

    private static void AssertGrantsNothing(string roleValue)
    {
        GatewayRoleExtensions.TryParseGlobalRole(roleValue, out _).ShouldBeFalse(roleValue);
        GatewayRoleExtensions.TryParseRole(roleValue, out _).ShouldBeFalse(roleValue);
        GatewayRoleExtensions.TryParseGatewayRoleValue(roleValue, out _).ShouldBeFalse(roleValue);
        GatewayAdminPolicy.IsGatewayAdminRole(roleValue).ShouldBeFalse(roleValue);

        var principal = Bearer(RoleClaim(roleValue));
        var evaluator = new GatewayRoleEvaluator();
        GatewayAdminPolicy.IsGatewayAdmin(principal).ShouldBeFalse(roleValue);
        evaluator.GetEffectiveRoles(principal).ShouldBeEmpty(roleValue);

        var context = SecurityPrincipalContext.FromPrincipal(principal);
        context.IsGatewayAdmin.ShouldBeFalse(roleValue);
        foreach (var role in Enum.GetValues<GatewayRole>())
        {
            evaluator.HasRole(principal, role).ShouldBeFalse($"{roleValue} -> {role}");
            evaluator.HasRole(principal, role.ToString()).ShouldBeFalse($"{roleValue} -> {role}");
            evaluator.HasExactRole(principal, role.ToString()).ShouldBeFalse($"{roleValue} -> {role}");
            GatewayRoleEvaluator.HasTenantBoundRole(principal, role.ToString()).ShouldBeFalse($"{roleValue} -> {role}");
            context.HasRole(role).ShouldBeFalse($"{roleValue} -> {role}");
            context.HasRole(role.ToString()).ShouldBeFalse($"{roleValue} -> {role}");
        }
    }

    private static AuthorizationSnapshot Snapshot(ClaimsPrincipal principal, GatewayRoleEvaluator evaluator)
    {
        var context = SecurityPrincipalContext.FromPrincipal(principal);
        return new AuthorizationSnapshot(
            GatewayAdminPolicy.IsGatewayAdmin(principal),
            context.IsGatewayAdmin,
            [.. evaluator.GetEffectiveRoles(principal).Select(r => r.ToString())],
            [.. context.Roles],
            [.. Enum.GetValues<GatewayRole>().Where(r => evaluator.HasRole(principal, r)).Select(r => r.ToString())],
            context.UserSid.Value,
            [.. principal.GetAllUserSids().Select(s => s.Value)],
            [.. TokenRevocationKeys.GetLookupKeys(principal)]);
    }

    private static Claim RoleClaim(string value) => new(ClaimTypes.Role, value);

    private static ClaimsPrincipal Bearer(params Claim[] extra)
    {
        var claims = new List<Claim>
        {
            new("sub", "user-1851"),
            IdentityClaimIssuers.CreatePrimarySidClaim(UserSid),
        };
        claims.AddRange(extra);
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
    }

    private static async Task<AuthenticateResult> AuthenticateForwardAuthAsync(ForwardAuthOptions forward, string user, string roles)
    {
        var options = new GatewayOptions
        {
            Authentication = new AuthenticationOptions { Mode = AuthenticationMode.Upstream, ForwardAuth = forward },
        };
        var gatewayOptions = Microsoft.Extensions.Options.Options.Create(options);
        var handler = new ForwardAuthAuthenticationHandler(
            new StaticOptionsMonitor<AuthenticationSchemeOptions>(new AuthenticationSchemeOptions()),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            gatewayOptions,
            new TrustedProxyValidator(gatewayOptions),
            null,
            new TestWebHostEnvironment());
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("10.0.0.1");
        context.Request.Headers["X-Forwarded-User"] = user;
        context.Request.Headers["X-Forwarded-Roles"] = roles;
        await handler.InitializeAsync(new AuthenticationScheme(GatewayAuthSchemes.ForwardAuth, null, typeof(ForwardAuthAuthenticationHandler)), context);
        return await handler.AuthenticateAsync();
    }

    private sealed record AuthorizationSnapshot(
        bool IsGatewayAdmin,
        bool ContextIsGatewayAdmin,
        string[] EffectiveRoles,
        string[] ContextRoles,
        string[] HeldRoles,
        string UserSid,
        string[] AllUserSids,
        string[] RevocationKeys);

    /// <summary>A Development web host environment (ForwardAuth without a shared secret is accepted only there).</summary>
    private sealed class TestWebHostEnvironment : Microsoft.AspNetCore.Hosting.IWebHostEnvironment
    {
        public string WebRootPath { get; set; } = string.Empty;

        public Microsoft.Extensions.FileProviders.IFileProvider WebRootFileProvider { get; set; } = new Microsoft.Extensions.FileProviders.NullFileProvider();

        public string ApplicationName { get; set; } = "Autheris.Tests.Unit";

        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = new Microsoft.Extensions.FileProviders.NullFileProvider();

        public string ContentRootPath { get; set; } = string.Empty;

        public string EnvironmentName { get; set; } = "Development";
    }
}
