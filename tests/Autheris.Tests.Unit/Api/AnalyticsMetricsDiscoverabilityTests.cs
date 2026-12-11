namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestDoubles;
using Shouldly;
using Xunit;
using Kit = DbtSemanticManifestEndpointTests;

/// <summary>
/// Issue #1817 (CH2-1): <c>GET /api/v1/analytics/metrics</c> lists only metrics whose semantic models the caller can discover, with the
/// decision MCP <c>list_metrics</c> makes (#1773): one shared filter, so both channels give the same list.
/// </summary>
public sealed class AnalyticsMetricsDiscoverabilityTests
{
    private static readonly TenantId TenantA = new("tenant-a");

    private static DbtSemanticModel Model(string name, string measure) =>
        new(name, "Model", "sales.public." + name, [new DbtEntity("id", "primary", "Id")], [new DbtMeasure(measure, "sum", "amount", "Measure")], [new DbtDimension("region", "categorical", "Region")]);

    private static DbtMetric Metric(string name, string model, string measure, string label) =>
        new(name, "simple", "desc", label, null, "{ \"measure\": \"" + measure + "\" }", ["region"], [measure],
            new Dictionary<string, string> { ["model"] = model }, Unit: "EUR");

    private static async Task<InMemorySemanticCatalog> CatalogAsync(bool withSecret)
    {
        var catalog = new InMemorySemanticCatalog();
        var models = new List<DbtSemanticModel> { Model("open_model", "open_m") };
        var metrics = new List<DbtMetric> { Metric("open_metric", "open_model", "open_m", "Open label") };
        if (withSecret)
        {
            models.Add(Model("secret_model", "secret_m"));
            metrics.Add(Metric("secret_metric", "secret_model", "secret_m", "Secret label"));
        }

        await catalog.RegisterManifestAsync(new DbtSemanticManifest(models, metrics, "1.0"), TenantA);
        return catalog;
    }

    private static DiscoverableObjectsDiscoveryService HidingSecretModel() =>
        new(id => !string.Equals(id.TableName, "secret_model", StringComparison.Ordinal));

    private static SemanticTenancy Tenancy() => new(TenancyShape.Multi.Owner());

    private static ClaimsPrincipal Agent()
    {
        var identity = (ClaimsIdentity)Kit.Principal("tenant-a", "Analyst").Identity!;
        identity.AddClaim(new Claim("scp", "Agent.Read"));
        return new ClaimsPrincipal(identity);
    }

    private static async Task<(int Status, string Body, string ETag)> RestListAsync(
        InMemorySemanticCatalog catalog, ClaimsPrincipal user, Autheris.Application.Catalog.Discovery.IDiscoveryService? discovery)
    {
        var ctx = Kit.Context(user);
        var result = await AnalyticsEndpoints.HandleListMetricsCachedAsync(ctx, catalog, Tenancy(), discovery);
        var (status, body) = await Kit.RunAsync(result, ctx);
        return (status, body, ctx.Response.Headers.ETag.ToString());
    }

    private static string[] MetricNames(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return [.. doc.RootElement.GetProperty("metrics").EnumerateArray().Select(m => m.GetProperty("name").GetString()!).Order(StringComparer.Ordinal)];
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestMetricsList_HiddenModel_IsAbsent_SameListAsMcp()
    {
        var catalog = await CatalogAsync(withSecret: true);
        var discovery = HidingSecretModel();
        var analyst = Kit.Principal("tenant-a", "Analyst");

        var rest = await RestListAsync(catalog, analyst, discovery);
        var mcp = await McpSemanticTools.ExecuteListMetricsAsync(
            catalog, analyst, Tenancy(), null, SemanticMetricDiscoverability.For(discovery, analyst, CatalogChannel.Mcp));

        rest.Status.ShouldBe(200);
        rest.Body.ShouldNotContain("secret_metric");
        rest.Body.ShouldNotContain("Secret label");
        MetricNames(rest.Body).ShouldBe(["open_metric"]);
        MetricNames(mcp).ShouldBe(MetricNames(rest.Body));
        JsonDocument.Parse(rest.Body).RootElement.GetProperty("total").GetInt32().ShouldBe(1);
        discovery.Callers.ShouldContain(c => c.Channel == CatalogChannel.Rest && c.Tenant == TenantA);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestMetricsList_AgentToken_HiddenModel_IsAbsent()
    {
        var catalog = await CatalogAsync(withSecret: true);
        var agent = Agent();
        AgentOutputGuardMiddleware.IsAgentCaller(agent, new GatewayOptions()).ShouldBeTrue();

        var rest = await RestListAsync(catalog, agent, HidingSecretModel());

        rest.Status.ShouldBe(200);
        MetricNames(rest.Body).ShouldBe(["open_metric"]);
        rest.Body.ShouldNotContain("secret");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestMetricsList_WithoutDiscovery_FailsClosed_AdministratorStillSeesEverything()
    {
        var catalog = await CatalogAsync(withSecret: true);

        var analyst = await RestListAsync(catalog, Kit.Principal("tenant-a", "Analyst"), discovery: null);
        var admin = await RestListAsync(catalog, Kit.Principal("tenant-a", "GovernanceAdmin"), discovery: null);

        MetricNames(analyst.Body).ShouldBeEmpty();
        MetricNames(admin.Body).ShouldBe(["open_metric", "secret_metric"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestMetricsList_ETag_IsComputedAfterTheFilter_AndNeverReflectsAHiddenMetric()
    {
        var withSecret = await RestListAsync(await CatalogAsync(withSecret: true), Kit.Principal("tenant-a", "Analyst"), HidingSecretModel());
        var withoutSecret = await RestListAsync(await CatalogAsync(withSecret: false), Kit.Principal("tenant-a", "Analyst"), HidingSecretModel());

        withSecret.ETag.ShouldNotBeNullOrEmpty();
        withSecret.ETag.ShouldBe(withoutSecret.ETag);
        withSecret.Body.ShouldBe(withoutSecret.Body);
    }
}
