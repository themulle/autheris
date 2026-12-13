using Autheris.Tests.Unit.TestSupport;
namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Api.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ClaimsNormalizerTests : IDisposable
{
    public void Dispose()
    {
    }

    [Fact]
    public void RealmBinding_OverwritesIdpTenantIdClaim()
    {
        var realm = new IdentityRealm(
            "enterprise-realm",
            IdentityRealmKind.Customer);


        var identity = new ClaimsIdentity(
        [
            new Claim("autheris:realm", "enterprise-realm"),
            new Claim("tenant_id", "untrusted-idp-tenant-claim"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-100")
        ], "Oidc");

        var tenantClaims = identity.FindAll("tenant_id").ToList();
        tenantClaims.Count.ShouldBe(1);
        tenantClaims.Single().Value.ShouldBe();
        identity.FindFirst("autheris:tenant_source")!.Value.ShouldBe("realm");
    }
}
