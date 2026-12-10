using System.Threading.Tasks;
using Autheris.Api.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.ConsentRequests;

/// <summary>
/// Issue #1627: the consent list and grant record proof query parameters use the glossary names (<c>tableName</c>, <c>objectId</c>,
/// <c>granteeRef.id</c>). A request with a former name is refused, never answered as if the filter were absent (which would widen the result).
/// </summary>
public sealed class ConsentQueryParameterGlossaryTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task RequestList_LegacyTableParameter_Returns400_NoEcho()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var reader = ConsentApiTestHarness.BuildAppPrincipal("tenant-a", harness.RegisteredClientId, ExternalApiPermissions.ConsentRead);

        var response = await harness.ListRequestsAsync(reader, ("table", "secret_orders"));

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldNotContain("secret_orders");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("grantee")]
    [InlineData("table")]
    public async Task Proof_LegacyFilterParameter_Returns400_NoEcho(string name)
    {
        await using var harness = ConsentApiTestHarness.Create();
        var verifier = ConsentApiTestHarness.BuildAppPrincipal("tenant-a", harness.RegisteredClientId, ExternalApiPermissions.GrantsVerify);

        var response = await harness.EvaluateProofAsync(verifier, (name, "S-1-5-21-VICTIM"));

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldContain("INVALID_QUERY");
        response.Body.ShouldNotContain("S-1-5-21-VICTIM");
    }

    [Fact]
    public async Task Proof_WithoutLegacyNames_IsAnswered()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var verifier = ConsentApiTestHarness.BuildAppPrincipal("tenant-a", harness.RegisteredClientId, ExternalApiPermissions.GrantsVerify);

        (await harness.EvaluateProofAsync(verifier)).StatusCode.ShouldBe(StatusCodes.Status200OK);
    }
}
