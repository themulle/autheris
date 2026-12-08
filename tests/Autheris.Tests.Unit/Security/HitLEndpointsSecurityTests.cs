namespace Autheris.Tests.Unit.Security;

using System.Linq;
using Autheris.Api.Endpoints;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class HitLEndpointsSecurityTests
{
    [Fact]
    public void LegacyTenantIdQuery_IsNotHonoured()
    {
        // SEC-1625-12: the ticket decision route binds no tenant selector at all; a sent ?tenantId= is never read (the pending listing is part of the approval inbox).
        var endpoints = TenantOverrideTestSupport.MapRoutes(app => app.MapHitLEndpoints());
        var pending = TenantOverrideTestSupport.Find(endpoints, "POST", "/api/v1/governance/hitl/tickets/{ticketId}/decision");

        TenantOverrideTestSupport.ParameterNames(pending).Select(n => n.ToLowerInvariant()).ShouldNotContain("tenantid");
        TenantOverrideTestSupport.ParameterNames(pending).Select(n => n.ToLowerInvariant()).ShouldNotContain("tenant");
    }
}
