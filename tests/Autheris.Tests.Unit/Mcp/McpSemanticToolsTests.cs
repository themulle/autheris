namespace Autheris.Tests.Unit.Mcp;

using Autheris.Tests.Common;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class McpSemanticToolsTests
{
    private static System.Security.Claims.ClaimsPrincipal AdminPrincipal() =>
        new(new System.Security.Claims.ClaimsIdentity(
        [
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, "S-1-5-21-ADMIN"),
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Name, "admin"),
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Role, "GovernanceAdmin")
        ], "TestAuth"));

    [Fact]
    public void Definitions_ExposesListAndDescribeMetricsTools()
    {
        var defs = McpSemanticTools.Definitions();
        defs.ShouldContain(d => d.Name == "list_metrics");
        defs.ShouldContain(d => d.Name == "describe_metric");
    }

    [Fact]
    public async Task ExecuteListAndDescribeMetrics_ReturnsAccurateJson()
    {
        var single = Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions { Tenancy = new Autheris.Domain.Options.TenancyOptions { DefaultTenantId = "default-tenant" } });
        var catalog = new InMemorySemanticCatalog(single);
        var tenancy = new SemanticTenancy(Autheris.Tests.Common.TenancyShape.Single.Owner());
        var admin = AdminPrincipal();
        var manifest = new DbtSemanticManifest(
            SemanticModels: new List<DbtSemanticModel>(),
            Metrics: new List<DbtMetric>
            {
                new DbtMetric(
                    Name: "arr",
                    Type: "simple",
                    Description: "Annual Recurring Revenue",
                    Label: "ARR",
                    Filter: null,
                    TypeParams: null,
                    Dimensions: new[] { "region", "product" },
                    Measures: new[] { "revenue" },
                    Meta: new Dictionary<string, string> { ["unit"] = "EUR" }
                )
            });
        await catalog.RegisterManifestAsync(manifest, Autheris.Tests.Common.TestTenants.Default);

        // 1. List metrics
        var listJson = await McpSemanticTools.ExecuteListMetricsAsync(catalog, admin, tenancy, null);
        using var listDoc = JsonDocument.Parse(listJson);
        listDoc.RootElement.GetProperty("total").GetInt32().ShouldBe(1);
        listDoc.RootElement.GetProperty("metrics")[0].GetProperty("name").GetString().ShouldBe("arr");

        // 2. Describe metric
        var describeJson = await McpSemanticTools.ExecuteDescribeMetricAsync(catalog, admin, tenancy, """{ "metric": "arr" }""");
        using var descDoc = JsonDocument.Parse(describeJson);
        descDoc.RootElement.GetProperty("label").GetString().ShouldBe("ARR");
        descDoc.RootElement.GetProperty("meta").GetProperty("unit").GetString().ShouldBe("EUR");

        // 3. Describe non-existent metric returns error JSON
        var notFoundJson = await McpSemanticTools.ExecuteDescribeMetricAsync(catalog, admin, tenancy, """{ "metric": "non_existent" }""");
        notFoundJson.ShouldContain("not found");
    }

    private static ClaimsPrincipal Analyst(string tenant) =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-" + tenant),
            new Claim(ClaimTypes.Name, "analyst"),
            new Claim(ClaimTypes.Role, "Analyst"),
            new Claim("tenant_id", tenant)
        ], "TestAuth"));

    private static readonly Autheris.Application.Catalog.Semantic.SemanticMetricDiscoverability.DiscoverableFilter AllDiscoverable =
        (candidates, _) => ValueTask.FromResult<IReadOnlySet<Autheris.Domain.Common.TableIdentifier>>(new HashSet<Autheris.Domain.Common.TableIdentifier>(candidates));

    private static DbtSemanticModel InternalModel(string name = "internal_model", string measure = "m") =>
        new(name, "Model", "sales.public.orders", [new DbtEntity("id", "primary", "Id")], [new DbtMeasure(measure, "sum", "amount", "Measure")], [new DbtDimension("region", "categorical", "Region")]);

    private static DbtMetric MetricWithFilter(string name) =>
        new(name, "simple", "desc", "Label", "status = 'secret_filter'", "{ \"measure\": \"m\" }", ["region"], ["m"],
            new Dictionary<string, string> { ["model"] = "internal_model" }, Unit: "EUR");

    [Fact]
    [Trait("Category", "Security")]
    public async Task McpListMetrics_TenantScoped()
    {
        var catalog = new InMemorySemanticCatalog();
        var tenancy = new SemanticTenancy(Autheris.Tests.Common.TenancyShape.Multi.Owner());
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([InternalModel()], [MetricWithFilter("a_metric")], "1.0"), new Autheris.Domain.Common.TenantId("tenant-a"));
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([InternalModel()], [MetricWithFilter("b_metric")], "1.0"), new Autheris.Domain.Common.TenantId("tenant-b"));

        var listA = await McpSemanticTools.ExecuteListMetricsAsync(catalog, Analyst("tenant-a"), tenancy, null, AllDiscoverable);
        var listB = await McpSemanticTools.ExecuteListMetricsAsync(catalog, Analyst("tenant-b"), tenancy, null, AllDiscoverable);

        listA.ShouldContain("a_metric");
        listA.ShouldNotContain("b_metric");
        listB.ShouldContain("b_metric");
        listB.ShouldNotContain("a_metric");
        var describeForeign = await McpSemanticTools.ExecuteDescribeMetricAsync(catalog, Analyst("tenant-a"), tenancy, """{ "metric": "b_metric" }""", AllDiscoverable);
        describeForeign.ShouldContain("not found");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task McpListMetrics_NoSid_IsEmpty_InBothModes()
    {
        var catalog = new InMemorySemanticCatalog();
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([InternalModel()], [MetricWithFilter("a_metric")], "1.0"), new Autheris.Domain.Common.TenantId("tenant-a"));
        var noSid = new ClaimsPrincipal(new ClaimsIdentity([new Claim("tenant_id", "tenant-a"), new Claim(ClaimTypes.Name, "x")], "TestAuth"));

        (await McpSemanticTools.ExecuteListMetricsAsync(catalog, noSid, new SemanticTenancy(Autheris.Tests.Common.TenancyShape.Multi.Owner()), null, AllDiscoverable)).ShouldNotContain("a_metric");
        (await McpSemanticTools.ExecuteListMetricsAsync(catalog, noSid, new SemanticTenancy(Autheris.Tests.Common.TenancyShape.Single.Owner()), null, AllDiscoverable)).ShouldNotContain("a_metric");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task McpDescribeMetric_NonAdmin_NoFilterTemplate()
    {
        var catalog = new InMemorySemanticCatalog();
        var tenancy = new SemanticTenancy(Autheris.Tests.Common.TenancyShape.Multi.Owner());
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([InternalModel()], [MetricWithFilter("a_metric")], "1.0"), new Autheris.Domain.Common.TenantId("tenant-a"));

        var analystList = await McpSemanticTools.ExecuteListMetricsAsync(catalog, Analyst("tenant-a"), tenancy, null, AllDiscoverable);
        var analystDescribe = await McpSemanticTools.ExecuteDescribeMetricAsync(catalog, Analyst("tenant-a"), tenancy, """{ "metric": "a_metric" }""", AllDiscoverable);
        var admin = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ADMIN"), new Claim(ClaimTypes.Name, "admin"),
            new Claim(ClaimTypes.Role, "GovernanceAdmin"), new Claim("tenant_id", "tenant-a")
        ], "TestAuth"));
        var adminDescribe = await McpSemanticTools.ExecuteDescribeMetricAsync(catalog, admin, tenancy, """{ "metric": "a_metric" }""");

        foreach (var json in new[] { analystList, analystDescribe })
        {
            json.ShouldContain("a_metric");
            json.ShouldNotContain("secret_filter");
            json.ShouldNotContain("internal_model");
        }

        adminDescribe.ShouldContain("secret_filter");
    }

    // #1773: list_metrics and describe_metric show only metrics of semantic models the caller can discover (the describe_dataset decision).
    private static async Task<InMemorySemanticCatalog> TwoModelCatalogAsync()
    {
        var catalog = new InMemorySemanticCatalog();
        var open = MetricWithFilter("open_metric") with { Measures = ["open_m"], Meta = new Dictionary<string, string> { ["model"] = "open_model" } };
        var secret = MetricWithFilter("secret_metric") with { Measures = ["secret_m"], Meta = new Dictionary<string, string> { ["model"] = "secret_model" }, Label = "Secret label" };
        await catalog.RegisterManifestAsync(
            new DbtSemanticManifest([InternalModel("open_model", "open_m"), InternalModel("secret_model", "secret_m")], [open, secret], "1.0"),
            new Autheris.Domain.Common.TenantId("tenant-a"));
        return catalog;
    }

    private static Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService HidingSecretModel() =>
        new(id => !string.Equals(id.TableName, "secret_model", System.StringComparison.Ordinal));

    private static Autheris.Application.Catalog.Semantic.SemanticMetricDiscoverability.DiscoverableFilter Filter(Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService discovery, string tenant) =>
        (candidates, ct) => discovery.FilterDiscoverableAsync(
            candidates, new Autheris.Application.Catalog.Interfaces.CatalogCaller(Analyst(tenant), new Autheris.Domain.Common.TenantId(tenant), Autheris.Application.Catalog.Interfaces.CatalogChannel.Mcp), ct);

    [Fact]
    [Trait("Category", "Security")]
    public async Task ListMetrics_HiddenModel_IsAbsent()
    {
        var catalog = await TwoModelCatalogAsync();
        var tenancy = new SemanticTenancy(Autheris.Tests.Common.TenancyShape.Multi.Owner());
        var discovery = HidingSecretModel();

        var json = await McpSemanticTools.ExecuteListMetricsAsync(catalog, Analyst("tenant-a"), tenancy, null, Filter(discovery, "tenant-a"));

        json.ShouldContain("open_metric");
        json.ShouldNotContain("secret_metric");
        json.ShouldNotContain("Secret label");
        JsonDocument.Parse(json).RootElement.GetProperty("total").GetInt32().ShouldBe(1);
        discovery.Callers.ShouldNotBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DescribeMetric_HiddenModel_AnswersLikeUnknown()
    {
        var catalog = await TwoModelCatalogAsync();
        var tenancy = new SemanticTenancy(Autheris.Tests.Common.TenancyShape.Multi.Owner());
        var filter = Filter(HidingSecretModel(), "tenant-a");

        var hidden = await McpSemanticTools.ExecuteDescribeMetricAsync(catalog, Analyst("tenant-a"), tenancy, """{ "metric": "secret_metric" }""", filter);
        var unknown = await McpSemanticTools.ExecuteDescribeMetricAsync(catalog, Analyst("tenant-a"), tenancy, """{ "metric": "secret_metric" }""".Replace("secret_metric", "no_such_metric"), filter);
        var open = await McpSemanticTools.ExecuteDescribeMetricAsync(catalog, Analyst("tenant-a"), tenancy, """{ "metric": "open_metric" }""", filter);

        hidden.ShouldBe(unknown);
        hidden.ShouldContain(McpErrorCodes.MetricNotFound);
        open.ShouldContain("open_metric");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ListMetrics_WithoutDiscovery_FailsClosed()
    {
        var catalog = await TwoModelCatalogAsync();
        var tenancy = new SemanticTenancy(Autheris.Tests.Common.TenancyShape.Multi.Owner());

        var list = await McpSemanticTools.ExecuteListMetricsAsync(catalog, Analyst("tenant-a"), tenancy, null);
        var describe = await McpSemanticTools.ExecuteDescribeMetricAsync(catalog, Analyst("tenant-a"), tenancy, """{ "metric": "open_metric" }""");
        Autheris.Application.Catalog.Semantic.SemanticMetricDiscoverability.DiscoverableFilter failing = (_, _) => throw new System.InvalidOperationException("discovery down");
        var failed = await McpSemanticTools.ExecuteListMetricsAsync(catalog, Analyst("tenant-a"), tenancy, null, failing);

        list.ShouldNotContain("open_metric");
        failed.ShouldNotContain("open_metric");
        describe.ShouldContain(McpErrorCodes.MetricNotFound);
    }

    [Fact]
    public async Task ListMetrics_ManifestAdministrator_SeesEveryMetric()
    {
        var catalog = await TwoModelCatalogAsync();
        var tenancy = new SemanticTenancy(Autheris.Tests.Common.TenancyShape.Multi.Owner());
        var admin = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ADMIN"), new Claim(ClaimTypes.Role, "GovernanceAdmin"), new Claim("tenant_id", "tenant-a")
        ], "TestAuth"));

        var json = await McpSemanticTools.ExecuteListMetricsAsync(catalog, admin, tenancy, null, Filter(HidingSecretModel(), "tenant-a"));

        json.ShouldContain("secret_metric");
    }
}
