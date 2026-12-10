using System.Linq;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

/// <summary>
/// Issue #1627 (WP3): the catalog vocabulary leaves REST in UPPER_SNAKE, the kind filter is parsed strictly and case-insensitively, and the
/// persisted and hashed lowercase tokens stay as they are.
/// </summary>
public sealed class ExternalCatalogKindTests
{
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("2")]
    [InlineData("-1")]
    [InlineData("TABLE,VIEW")]
    [InlineData("metricView<script>")]
    public async Task KindFilter_NumericOrUnknown_Returns400_NoEcho(string kind)
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("pg", "customers", ownerTenantId: "tenant-a");
        var person = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Apps.Read");

        var response = await harness.ListObjectsAsync(person, kind: kind);

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.ReadJson().GetProperty("detail").GetString()!.ShouldNotContain(kind);
        response.Body.ShouldNotContain("customers");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("VIEW")]
    [InlineData("view")]
    [InlineData("View")]
    public async Task KindFilter_CaseInsensitive_Succeeds(string kind)
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        var view = harness.AddTable("pg", "v_customers", ownerTenantId: "tenant-a", kind: DiscoveryObjectKind.View);
        harness.AddTable("pg", "customers", ownerTenantId: "tenant-a");
        var person = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Apps.Read");

        var response = await harness.ListObjectsAsync(person, kind: kind);

        response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var item = response.ReadJson().GetProperty("items").EnumerateArray().ShouldHaveSingleItem();
        item.GetProperty("objectId").GetString().ShouldBe(view.Identifier.ToString());
        item.GetProperty("kind").GetString().ShouldBe("VIEW");
    }

    [Fact]
    public async Task ObjectList_EmitsUpperSnakeVocabularyOnly()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("pg", "customers", ownerTenantId: "tenant-a");
        var person = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Apps.Read");

        var item = (await harness.ListObjectsAsync(person)).ReadJson().GetProperty("items").EnumerateArray().ShouldHaveSingleItem();

        item.GetProperty("kind").GetString().ShouldBe("TABLE");
        item.GetProperty("callerState").GetProperty("access").GetString().ShouldBeOneOf("GRANTED", "REQUESTED", "EXPIRED", "NONE");
        item.GetProperty("columns").EnumerateArray()
            .Select(c => c.GetProperty("defaultMaskingState").GetString())
            .ShouldAllBe(s => s == "CLEAR" || s == "MASKED" || s == "PSEUDONYMISED");
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData(DiscoveryObjectKind.Table, "table", "TABLE")]
    [InlineData(DiscoveryObjectKind.MetricView, "metric_view", "METRIC_VIEW")]
    [InlineData(DiscoveryObjectKind.SemanticModel, "semantic_model", "SEMANTIC_MODEL")]
    public void PersistedToken_Unchanged_WireNameIsUpperSnake(DiscoveryObjectKind kind, string persisted, string wire)
    {
        // The persisted catalog projection and the object hash keep the lowercase token; only the egress spelling changes.
        kind.ToWireName().ShouldBe(persisted);
        kind.ToWire().ShouldBe(wire);
        MetricViewColumnRole.Measure.ToWireName().ShouldBe("measure");
        MetricViewColumnRole.Measure.ToWire().ShouldBe("MEASURE");
        ContainerKind.DataProduct.ToWire().ShouldBe("DATA_PRODUCT");
    }
}
