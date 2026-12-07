namespace Autheris.Tests.Unit.Api;

using Autheris.Api.Endpoints;
using Shouldly;
using Xunit;

public sealed class AdminOpenApiScopeTests
{
    [Theory]
    [InlineData("api/v1/governance/classifications")]
    [InlineData("api/v1/admin/consent/routes")]
    [InlineData("api/admin/trusted-documents")]
    [InlineData("api/governance/foo")]
    [InlineData("api/v1/tenants/{id}")]
    public void Includes_AllowlistedPrefixes(string path) => AdminOpenApiScope.Includes(path).ShouldBeTrue();

    [Fact]
    [Trait("Category", "Security")]
    public void Includes_OnlyAllowlistedPrefixes()
    {
        // SEC-1626-9
        foreach (var path in new[]
        {
            "", "api/v1/catalog/objects", "odata/v4/$openapi", "api/v1/openapi/external.json",
            "api/v1/governanceX/foo", "xapi/v1/governance/foo", "api/v1/admin", "ui/swagger", "scim/v2/{realmId}/Schemas",
        })
        {
            AdminOpenApiScope.Includes(path).ShouldBeFalse(path);
        }

        AdminOpenApiScope.Includes(null).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Excludes_DevAndTestAuthAndDiagnosticRoutes()
    {
        // SEC-1626-9
        foreach (var path in new[]
        {
            "api/dev/login/{u}", "api/dev/seed", "api/v1/admin/diagnostics/state", "api/admin/test-auth/token",
            "api/v1/admin/dev/x", "api/v1/governance/health/probe", "api/admin/testauth",
        })
        {
            AdminOpenApiScope.Includes(path).ShouldBeFalse(path);
        }
    }
}
