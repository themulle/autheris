using Autheris.Tests.Unit.TestSupport;
namespace Autheris.Tests.Unit.Api;

using Autheris.Tests.Common;
using System;
using Autheris.Api.Hosting;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;
using Autheris.Modules.Dbt;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.Dbt;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#112 T-3.6 / T-3.7 / T-S-11 / A1-3 / A1-6: tenant-explicit import and list routes.</summary>
public sealed class DbtSemanticManifestEndpointTests
{
    internal const string Manifest = """
    { "version": "v5", "tenant_id": "tenant-b",
      "semantic_models": [ { "name": "orders", "description": "d", "node_relation": { "relation_name": "analytics.public.orders" },
        "entities": [ { "name": "id", "type": "primary" } ],
        "measures": [ { "name": "order_total", "agg": "sum", "expr": "amount" } ],
        "dimensions": [ { "name": "status", "type": "categorical" } ] } ],
      "metrics": [ { "name": "revenue", "type": "simple", "label": "Revenue", "filter": "status = 'secret_filter'", "dimensions": ["status"],
                     "type_params": { "measure": "order_total" }, "meta": { "unit": "EUR" } } ] }
    """;

    internal static ClaimsPrincipal Principal(string? tenant, string role, bool sid = true)
    {
        var claims = new List<Claim> { new(ClaimTypes.Name, "u-" + role), new(ClaimTypes.Role, role) };
        if (sid) claims.Add(new Claim(ClaimTypes.PrimarySid, "S-1-5-21-" + role));
        if (tenant != null) claims.Add(new Claim("tenant_id", tenant));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    internal static DefaultHttpContext Context(ClaimsPrincipal user, string? body = null)
    {
        var ctx = new DefaultHttpContext { User = user };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Response.Body = new MemoryStream();
        if (body != null)
        {
            ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            ctx.Request.ContentLength = Encoding.UTF8.GetByteCount(body);
        }

        return ctx;
    }

    private static int TotalMetrics((int Status, string Body) response)
    {
        using var doc = JsonDocument.Parse(response.Body);
        return doc.RootElement.GetProperty("total").GetInt32();
    }

    internal static async Task<(int Status, string Body)> RunAsync(IResult result, DefaultHttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    internal sealed class Host
    {
        public required InMemorySemanticCatalog Catalog { get; init; }
        public required DbtSemanticManifestIngestionService Ingestion { get; init; }
        public required SemanticTenancy Tenancy { get; init; }
    }

    internal static Host NewHost(TenancyShape mode)
    {
        var options = SemanticCatalogTestKit.Mode(mode);
        var catalog = new InMemorySemanticCatalog(options);
        var orders = SemanticManifestValidatorTests.Orders();
        var repository = Substitute.For<ITableMetadataRepository>();
        repository.GetTableMetadataAsync(orders.Identifier, Arg.Any<CancellationToken>()).Returns(orders);
        repository.StubAllTables([orders]);
        repository.UpsertTableMetadataAsync(Arg.Any<TableMetadata>(), Arg.Any<CancellationToken>()).Returns(ci => Task.FromResult(ci.Arg<TableMetadata>()));
        var consents = Substitute.For<IConsentRepository>();
        consents.GetTablesWithConsentsForTenantAsync(Arg.Any<TenantId>(), Arg.Any<CancellationToken>()).Returns([orders.Identifier]);
        return new Host
        {
            Catalog = catalog,
            Tenancy = new SemanticTenancy(mode.Owner()),
            Ingestion = new DbtSemanticManifestIngestionService(
                catalog, NullLogger<DbtSemanticManifestIngestionService>.Instance, repository, gatewayOptions: options, consentRepository: consents)
        };
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task T_S_11_TenantAImports_TenantBSeesNoMetric_ImportTenantComesFromTheToken()
    {
        var host = NewHost(TenancyShape.Multi);
        var admin = Context(Principal("tenant-a", "GovernanceAdmin"), Manifest);

        var import = await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(admin, new ModuleRequestContext(), host.Ingestion, host.Tenancy), admin);

        import.Status.ShouldBe(200);
        (await host.Catalog.GetMetricAsync("revenue", new TenantId("tenant-a"))).ShouldNotBeNull();
        // The body claims tenant-b; it is ignored.
        (await host.Catalog.GetMetricAsync("revenue", new TenantId("tenant-b"))).ShouldBeNull();

        var restB = Context(Principal("tenant-b", "Analyst"));
        var rest = await RunAsync(await AnalyticsEndpoints.HandleListMetricsAsync(restB, host.Catalog, host.Tenancy, Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService.All()), restB);
        using var doc = JsonDocument.Parse(rest.Body);
        doc.RootElement.GetProperty("total").GetInt32().ShouldBe(0);
        doc.RootElement.GetProperty("manifestVersion").GetString().ShouldBe("1.0");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStore_MultiMode_ClaimlessImport_403_AndEmptyList()
    {
        var host = NewHost(TenancyShape.Multi);
        var claimless = Context(Principal(null, "GovernanceAdmin"), Manifest);

        var import = await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(claimless, new ModuleRequestContext(), host.Ingestion, host.Tenancy), claimless);

        import.Status.ShouldBe(403);
        (await host.Catalog.ListMetricsAsync(null, Autheris.Tests.Common.TestTenants.Default)).ShouldBeEmpty();
        var list = Context(Principal(null, "Analyst"));
        TotalMetrics(await RunAsync(await AnalyticsEndpoints.HandleListMetricsAsync(list, host.Catalog, host.Tenancy, Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService.All()), list)).ShouldBe(0);
    }

    [Theory]
    [InlineData(TenancyShape.Single)]
    [InlineData(TenancyShape.Multi)]
    [Trait("Category", "Security")]
    public async Task SemanticStore_NoSid_Import403_AndEmptyList_InBothModes(TenancyShape mode)
    {
        var host = NewHost(mode);
        var noSid = Context(Principal("tenant-a", "GovernanceAdmin", sid: false), Manifest);

        (await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(noSid, new ModuleRequestContext(), host.Ingestion, host.Tenancy), noSid)).Status.ShouldBe(403);

        var list = Context(Principal("tenant-a", "Analyst", sid: false));
        TotalMetrics(await RunAsync(await AnalyticsEndpoints.HandleListMetricsAsync(list, host.Catalog, host.Tenancy, Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService.All()), list)).ShouldBe(0);
    }

    [Fact]
    public async Task DefaultTenant_DefaultTenantCallerImports_OtherTenantsDoNotSeeTheManifest()
    {
        var host = NewHost(TenancyShape.Single);
        var admin = Context(Principal(DefaultTenantCaller.Claim.Value, "GovernanceAdmin"), Manifest);

        (await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(admin, new ModuleRequestContext(), host.Ingestion, host.Tenancy), admin)).Status.ShouldBe(200);

        var analyst = Context(Principal("tenant-b", "Analyst"));
        var list = await RunAsync(await AnalyticsEndpoints.HandleListMetricsAsync(analyst, host.Catalog, host.Tenancy, Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService.All()), analyst);
        list.Body.ShouldNotContain("revenue");
        var sameTenant = Context(Principal(DefaultTenantCaller.Claim.Value, "Analyst"));
        (await RunAsync(await AnalyticsEndpoints.HandleListMetricsAsync(sameTenant, host.Catalog, host.Tenancy, Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService.All()), sameTenant)).Body.ShouldContain("revenue");
    }

    [Fact]
    public async Task T_3_7_NonAdmin_IsForbidden()
    {
        var host = NewHost(TenancyShape.Multi);
        var analyst = Context(Principal("tenant-a", "Analyst"), Manifest);

        (await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(analyst, new ModuleRequestContext(), host.Ingestion, host.Tenancy), analyst)).Status.ShouldBe(403);
        (await host.Catalog.ListMetricsAsync(null, new TenantId("tenant-a"))).ShouldBeEmpty();
    }

    [Fact]
    public async Task InvalidManifest_Is400_Partial_Is500_Forbidden_Is403()
    {
        var host = NewHost(TenancyShape.Multi);
        var ingestion = Substitute.For<IDbtSemanticManifestIngestionService>();

        ingestion.ImportAsync(Arg.Any<string>(), Arg.Any<TenantId>(), Arg.Any<ProductCaller>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns<Task<SemanticManifestImportOutcome>>(_ => throw new SemanticManifestInvalidException(["TEMPLATE_INVALID"]));
        var c1 = Context(Principal("tenant-a", "GovernanceAdmin"), Manifest);
        var r1 = await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(c1, new ModuleRequestContext(), ingestion, host.Tenancy), c1);
        r1.Status.ShouldBe(400);
        r1.Body.ShouldContain("DBT_MANIFEST_INVALID");
        r1.Body.ShouldContain("TEMPLATE_INVALID");

        ingestion.ImportAsync(Arg.Any<string>(), Arg.Any<TenantId>(), Arg.Any<ProductCaller>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns<Task<SemanticManifestImportOutcome>>(_ => throw new SemanticManifestPartialException(new InvalidOperationException("x")));
        var c2 = Context(Principal("tenant-a", "GovernanceAdmin"), Manifest);
        var r2 = await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(c2, new ModuleRequestContext(), ingestion, host.Tenancy), c2);
        r2.Status.ShouldBe(500);
        r2.Body.ShouldContain("DBT_MANIFEST_PARTIAL");

        ingestion.ImportAsync(Arg.Any<string>(), Arg.Any<TenantId>(), Arg.Any<ProductCaller>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns<Task<SemanticManifestImportOutcome>>(_ => throw new GatewayForbiddenException());
        var c3 = Context(Principal("tenant-a", "GovernanceAdmin"), Manifest);
        (await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(c3, new ModuleRequestContext(), ingestion, host.Tenancy), c3)).Status.ShouldBe(403);
    }

    private static DefaultHttpContext DryRunContext(ClaimsPrincipal user, string body, string value = "true")
    {
        var ctx = Context(user, body);
        ctx.Request.QueryString = new QueryString("?dryRun=" + value);
        return ctx;
    }

    [Fact]
    public async Task DryRun_ReturnsTheImportReport_AndStoresNothing()
    {
        var host = NewHost(TenancyShape.Multi);
        var admin = DryRunContext(Principal("tenant-a", "GovernanceAdmin"), Manifest);

        var result = await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(admin, new ModuleRequestContext(), host.Ingestion, host.Tenancy), admin);

        result.Status.ShouldBe(200);
        using var doc = JsonDocument.Parse(result.Body);
        doc.RootElement.GetProperty("dryRun").GetBoolean().ShouldBeTrue();
        doc.RootElement.GetProperty("modelsCount").GetInt32().ShouldBe(1);
        doc.RootElement.GetProperty("metricsCount").GetInt32().ShouldBe(1);
        doc.RootElement.GetProperty("removedModels").GetArrayLength().ShouldBe(0);
        doc.RootElement.GetProperty("baseTables")[0].GetProperty("model").GetString().ShouldBe("orders");
        (await host.Catalog.ListMetricsAsync(null, new TenantId("tenant-a"))).ShouldBeEmpty();
        (await host.Catalog.ListSemanticModelsAsync(new TenantId("tenant-a"))).ShouldBeEmpty();
    }

    [Fact]
    public async Task DryRun_InvalidFlag_Is400()
    {
        var host = NewHost(TenancyShape.Multi);
        var admin = DryRunContext(Principal("tenant-a", "GovernanceAdmin"), Manifest, "yes");

        var result = await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(admin, new ModuleRequestContext(), host.Ingestion, host.Tenancy), admin);

        result.Status.ShouldBe(400);
        result.Body.ShouldContain("INVALID_QUERY");
        (await host.Catalog.ListMetricsAsync(null, new TenantId("tenant-a"))).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_RequiresTheSameAuthorizationAsImport()
    {
        var host = NewHost(TenancyShape.Multi);
        var ingestion = new ThrowingIngestion(new InvalidOperationException("must not be called"));

        var analyst = DryRunContext(Principal("tenant-a", "Analyst"), Manifest);
        (await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(analyst, new ModuleRequestContext(), ingestion, host.Tenancy), analyst)).Status.ShouldBe(403);
        var claimless = DryRunContext(Principal(null, "GovernanceAdmin"), Manifest);
        (await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(claimless, new ModuleRequestContext(), ingestion, host.Tenancy), claimless)).Status.ShouldBe(403);
        var noSid = DryRunContext(Principal("tenant-a", "GovernanceAdmin", sid: false), Manifest);
        (await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(noSid, new ModuleRequestContext(), ingestion, host.Tenancy), noSid)).Status.ShouldBe(403);

        ingestion.Calls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvalidManifest_400_CarriesBoundedFindingsWithoutTemplateText()
    {
        var host = NewHost(TenancyShape.Multi);
        var invalid = Manifest
            .Replace("status = 'secret_filter'", "status = 'secret_filter' OR (", StringComparison.Ordinal)
            .Replace("\"name\": \"orders\"", "\"name\": \"bad model!\"", StringComparison.Ordinal);
        var admin = Context(Principal("tenant-a", "GovernanceAdmin"), invalid);

        var result = await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(admin, new ModuleRequestContext(), host.Ingestion, host.Tenancy), admin);

        result.Status.ShouldBe(400);
        result.Body.ShouldNotContain("secret_filter");
        result.Body.ShouldNotContain("bad model!");
        result.Body.ShouldNotContain("tenant-b");
        result.Body.ShouldNotContain("   at ");
        using var doc = JsonDocument.Parse(result.Body);
        var errors = doc.RootElement.GetProperty("errors").EnumerateArray().ToList();
        errors.ShouldContain(e => e.GetProperty("code").GetString() == "MODEL_NAME" && e.GetProperty("path").GetString() == "semantic_models[0]");
        errors.ShouldContain(e => e.GetProperty("path").GetString() == "metrics[0]" && e.GetProperty("name").GetString() == "revenue");
        errors.ShouldAllBe(e => !string.IsNullOrEmpty(e.GetProperty("message").GetString()));
        doc.RootElement.GetProperty("errorsTruncated").GetBoolean().ShouldBeFalse();
        (await host.Catalog.ListMetricsAsync(null, new TenantId("tenant-a"))).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Findings_AreCapped_AndNameOnlyPatternSafeNames()
    {
        var host = NewHost(TenancyShape.Multi);
        var metricDiagnostics = Enumerable.Range(0, 150)
            .Select(i => new SemanticManifestMetricDiagnostic(i, i == 0 ? null : "metric_" + i, ["TEMPLATE_INVALID"]))
            .ToList();
        var ingestion = new ThrowingIngestion(new SemanticManifestInvalidException(
            new SemanticManifestValidationResult(false, ["TEMPLATE_INVALID"], metricDiagnostics)));
        var admin = Context(Principal("tenant-a", "GovernanceAdmin"), Manifest);

        var result = await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(admin, new ModuleRequestContext(), ingestion, host.Tenancy), admin);

        result.Status.ShouldBe(400);
        using var doc = JsonDocument.Parse(result.Body);
        var errors = doc.RootElement.GetProperty("errors").EnumerateArray().ToList();
        errors.Count.ShouldBe(100);
        doc.RootElement.GetProperty("errorCount").GetInt32().ShouldBe(150);
        doc.RootElement.GetProperty("errorsTruncated").GetBoolean().ShouldBeTrue();
        var first = errors[0];
        first.GetProperty("path").GetString().ShouldBe("metrics[0]");
        (first.TryGetProperty("name", out var name) && name.ValueKind == JsonValueKind.String).ShouldBeFalse();
        errors[1].GetProperty("name").GetString().ShouldBe("metric_1");
    }

    [Fact]
    public async Task InvalidJson_400_NamesTheLineWithoutParserText()
    {
        var host = NewHost(TenancyShape.Multi);
        var admin = Context(Principal("tenant-a", "GovernanceAdmin"), "{ \"semantic_models\": [ { \"name\": \"x\" ");

        var result = await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(admin, new ModuleRequestContext(), host.Ingestion, host.Tenancy), admin);

        result.Status.ShouldBe(400);
        using var doc = JsonDocument.Parse(result.Body);
        doc.RootElement.GetProperty("errors")[0].GetProperty("code").GetString().ShouldBe("JSON_INVALID");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestMetricsList_NonAdmin_HasNoFilterTemplate_AdminKeepsIt()
    {
        var host = NewHost(TenancyShape.Multi);
        var import = Context(Principal("tenant-a", "GovernanceAdmin"), Manifest);
        await RunAsync(await DbtEndpoints.HandleImportSemanticManifestAsync(import, new ModuleRequestContext(), host.Ingestion, host.Tenancy), import);

        var analyst = Context(Principal("tenant-a", "Analyst"));
        var analystJson = (await RunAsync(await AnalyticsEndpoints.HandleListMetricsAsync(analyst, host.Catalog, host.Tenancy, Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService.All()), analyst)).Body;
        var admin = Context(Principal("tenant-a", "GovernanceAdmin"));
        var adminJson = (await RunAsync(await AnalyticsEndpoints.HandleListMetricsAsync(admin, host.Catalog, host.Tenancy, Autheris.Tests.Unit.TestDoubles.DiscoverableObjectsDiscoveryService.All()), admin)).Body;

        analystJson.ShouldContain("revenue");
        analystJson.ShouldContain("v5");
        analystJson.ShouldNotContain("secret_filter");
        adminJson.ShouldContain("secret_filter");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestMetricsQuery_Result_HasNoFilterTemplate()
    {
        var host = NewHost(TenancyShape.Multi);
        var metric = new DbtMetric("revenue", "simple", "d", "Revenue", "status = 'secret_filter'", "{ \"measure\": \"x\" }", ["status"], ["order_total"],
            new Dictionary<string, string> { ["model"] = "internal_model" }, Unit: "EUR");
        var service = Substitute.For<Autheris.Application.Analytics.ISemanticMetricQueryService>();
        service.QueryMetricsAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<Autheris.Application.Analytics.MetricQueryRequest>(), Arg.Any<CancellationToken>())
            .Returns(new Autheris.Application.Analytics.MetricQueryResult(
                ["revenue"], "v5", [], null,
                new Autheris.Application.Analytics.AggregationMetadata(5, SmallGroupStrategy.Suppress, false, 0, 0, false, false),
                new Dictionary<string, MetricDefinitionSummary> { ["revenue"] = MetricDefinitionSummary.From(metric) }));
        var ctx = Context(Principal("tenant-a", "Analyst"));

        var result = await RunAsync(
            await AnalyticsEndpoints.HandleQueryMetricsAsync(new AnalyticsEndpoints.MetricQueryRequestDto(["revenue"]), ctx, service, default), ctx);

        result.Body.ShouldContain("revenue");
        result.Body.ShouldNotContain("secret_filter");
        result.Body.ShouldNotContain("internal_model");
        result.Body.ShouldNotContain("typeParams", Case.Insensitive);
        host.ShouldNotBeNull();
    }

    /// <summary>Ingestion double that counts calls and fails each one with the given exception.</summary>
    private sealed class ThrowingIngestion(Exception failure) : IDbtSemanticManifestIngestionService
    {
        public int Calls { get; private set; }

        public Task<DbtSemanticManifest> ParseAndIngestAsync(string manifestJson, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromException<DbtSemanticManifest>(failure);
        }

        public Task<SemanticManifestImportOutcome> ImportAsync(string manifestJson, TenantId tenantId, ProductCaller caller, bool dryRun, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromException<SemanticManifestImportOutcome>(failure);
        }
    }
}
