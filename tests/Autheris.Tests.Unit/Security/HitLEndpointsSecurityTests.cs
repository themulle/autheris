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
    }
}
