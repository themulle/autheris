namespace Autheris.Tests.Unit.Security;

using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Security.EntraAgentIdentityAdmissionTests;

/// <summary>Issue #1990: audit and decision records name an agent identity, its application id and its parent blueprint.</summary>
public sealed class EntraAgentIdentityAuditTests
{
    private static HttpContext Context(ClaimsPrincipal principal)
    {
        ((ClaimsIdentity)principal.Identity!).AddClaim(new Claim(ClaimTypes.PrimarySid, "token-realm|aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb"));
        return new DefaultHttpContext { User = principal };
    }

    private static ClaimsPrincipal OrdinaryApp() => new(new ClaimsIdentity(
    [
        new Claim("appid", OrdinaryClient),
        new Claim("idtyp", "app"),
        new Claim("oid", "sp-oid"),
        new Claim("roles", "Data.Read")
    ], "Bearer"));

    [Fact]
    [Trait("Category", "Security")]
    public void AuditRecord_CarriesAgentKind_AgentIdentityAndBlueprint()
    {
        var context = SecurityContextFactory.CreateFromHttpContext(Context(AdmittedAgent()));

        context.Caller.ShouldNotBeNull();
        context.Caller.SubjectKind.ShouldBe(CallerContext.AgentSubjectKind);
        context.Caller.ClientId.ShouldBe(Agent);
        context.Caller.AgentBlueprintAppId.ShouldBe(Blueprint);
        context.Caller.IsClientAsserted.ShouldBeFalse();

        var entry = new AuditLogEntry { EventType = "TEST", DetailsJson = "{\"a\":1}", Caller = context.Caller };
        using var doc = JsonDocument.Parse(entry.EffectiveDetailsJson);
        var caller = doc.RootElement.GetProperty("caller");
        caller.GetProperty("kind").GetString().ShouldBe("agent");
        caller.GetProperty("clientId").GetString().ShouldBe(Agent);
        caller.GetProperty("blueprint").GetString().ShouldBe(Blueprint);
        doc.RootElement.GetProperty("a").GetInt32().ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void AuditRecord_OfAnOrdinaryApplication_IsUnchanged()
    {
        var context = SecurityContextFactory.CreateFromHttpContext(Context(OrdinaryApp()));

        context.Caller!.SubjectKind.ShouldBeNull();
        context.Caller.AgentBlueprintAppId.ShouldBeNull();
        var entry = new AuditLogEntry { EventType = "TEST", Caller = context.Caller };
        using var doc = JsonDocument.Parse(entry.EffectiveDetailsJson);
        var caller = doc.RootElement.GetProperty("caller");
        caller.EnumerateObject().Select(p => p.Name).ShouldBe(["app", "ver", "query", "asserted", "clientId"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void DecisionRecord_ActorKind_IsAgent_ForAnAgentIdentity_AndServicePrincipalOtherwise()
    {
        PermissionAuditDetails.ResolveActorKind(SecurityContextFactory.CreateFromHttpContext(Context(AdmittedAgent())))
            .ShouldBe(PermissionAuditActorKind.Agent);
        PermissionAuditDetails.ResolveActorKind(SecurityContextFactory.CreateFromHttpContext(Context(OrdinaryApp())))
            .ShouldBe(PermissionAuditActorKind.ServicePrincipal);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(PermissionAuditActorKind.Agent, true)]
    [InlineData(PermissionAuditActorKind.ServicePrincipal, true)]
    [InlineData(PermissionAuditActorKind.User, false)]
    public void DecisionsByServicePrincipalsView_CoversAgentIdentities(PermissionAuditActorKind kind, bool expected)
    {
        var details = new PermissionAuditDetails("actor", "subject", "sales.public.orders", null, null, null, null, false, null, kind);
        var entry = new AuditLogEntry { EventType = AuditEventTypes.PermissionApproved, DetailsJson = details.ToDetailsJson() };

        AuditActorKindReader.Read(entry).ShouldBe(kind.ToString());
        AuditReadViews.Matches(AuditReadView.DecisionsByServicePrincipals, entry).ShouldBe(expected);
    }
}
