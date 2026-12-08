namespace Autheris.Tests.Integration;

using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Shouldly;
using Xunit;

public sealed class OpenApiIntegrationTests : IClassFixture<OpenApiIntegrationTests.HostFixture>, IClassFixture<OpenApiIntegrationTests.SwitchesOffFixture>
{
    private readonly WebApplicationFactory<Program> _factory;
    private readonly WebApplicationFactory<Program> _switchesOff;

    public OpenApiIntegrationTests(HostFixture factory, SwitchesOffFixture switchesOff)
    {
        _factory = factory;
        _switchesOff = switchesOff;
    }

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("OpenApiIntegrationTests"),
                // the seeded finance domain is only published when its source is enabled (issue #1640)
                ["Gateway:DataSources:Allowlist:0"] = "finance",
            });
        }
    }

    [Fact]
    public async Task OpenApiGlobalEndpoint_Returns200WithOpenApi31Json()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "ClusterAdmin");

        var response = await client.GetAsync("/odata/v4/$openapi");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("application/json");

        var json = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("openapi").GetString().ShouldBe("3.1.0");
        doc.RootElement.GetProperty("paths").EnumerateObject().Any().ShouldBeTrue();
    }

    [Fact]
    public async Task OpenApiDomainEndpoint_Returns200WithDomainScopedJson()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "ClusterAdmin");

        var response = await client.GetAsync("/odata/v4/$openapi?domain=finance");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("application/json");

        var json = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);
        var paths = doc.RootElement.GetProperty("paths");

        foreach (var path in paths.EnumerateObject())
        {
            path.Name.ShouldStartWith("/finance/");
        }
    }

    [Fact]
    public async Task OpenApiYamlFormat_ReturnsYamlContentTypeAndValidStructure()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "ClusterAdmin");

        var response = await client.GetAsync("/odata/v4/$openapi?format=yaml");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("application/yaml");

        var yaml = await response.Content.ReadAsStringAsync();
        yaml.ShouldContain("openapi: \"3.1.0\"");
        yaml.ShouldContain("paths:");
    }

    [Fact]
    public async Task SwaggerUiEndpoint_ReturnsHtmlWithExplorer()
    {
        var client = _factory.CreateClient();

        var response = await client.GetAsync("/ui/swagger");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("text/html");

        var html = await response.Content.ReadAsStringAsync();
        html.ShouldContain("swagger-ui");
        html.ShouldContain("SwaggerUIBundle");
        html.ShouldContain("/odata/v4/$openapi");
    }

    [Fact]
    public async Task OpenApiGlobalEndpoint_UnprivilegedUser_ReturnsForbidden()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-STANDARD-USER");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "StandardUser");

        var response = await client.GetAsync("/odata/v4/$openapi");
        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task IngestOpenApi_WithoutAdminRole_ReturnsForbidden()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-STANDARD-USER");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "StandardUser");

        var content = new System.Net.Http.StringContent("openapi: 3.0.0\ninfo:\n  title: Test\n  version: 1.0.0\npaths: {}", System.Text.Encoding.UTF8, "application/yaml");
        var response = await client.PostAsync("/api/v1/governance/catalog/ingest-openapi", content);

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task IngestOpenApi_ForeignTenantDomain_ReturnsForbidden()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-TENANT-PUBLISHER");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "SchemaPublisher");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", "tenant-alpha");

        var spec = """
        {
          "openapi": "3.1.0",
          "info": { "title": "Alpha Service", "version": "1.0.0" },
          "servers": [{ "url": "https://api.external.service" }],
          "paths": {},
          "components": { "schemas": {} }
        }
        """;
        var content = new System.Net.Http.StringContent(spec, System.Text.Encoding.UTF8, "application/json");
        // Tenant-alpha publisher attempting to ingest into foreign domain tenant-bravo must be forbidden
        var response = await client.PostAsync("/api/v1/governance/catalog/ingest-openapi?domain=tenant-bravo", content);
        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task IngestOpenApi_MatchingTenantDomain_Succeeds()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-TENANT-PUBLISHER");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "SchemaPublisher");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", "tenant-alpha");

        var spec = """
        {
          "openapi": "3.1.0",
          "info": { "title": "Alpha Service", "version": "1.0.0" },
          "servers": [{ "url": "https://api.external.service" }],
          "paths": {},
          "components": { "schemas": {} }
        }
        """;
        var content = new System.Net.Http.StringContent(spec, System.Text.Encoding.UTF8, "application/json");
        // Tenant-alpha publisher ingesting into own domain tenant-alpha succeeds
        var response = await client.PostAsync("/api/v1/governance/catalog/ingest-openapi?domain=tenant-alpha", content);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task OpenApiIndexEndpoint_Returns200WithCatalogAndDomains()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "ClusterAdmin");

        var response = await client.GetAsync("/api/v1/openapi");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("application/json");

        var json = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        root.GetProperty("totalDomains").GetInt32().ShouldBeGreaterThanOrEqualTo(1);
        root.GetProperty("totalTables").GetInt32().ShouldBeGreaterThanOrEqualTo(1);
        root.GetProperty("domains").EnumerateArray().Any(d => d.GetProperty("domain").GetString() == "finance").ShouldBeTrue();
    }

    [Fact]
    public async Task OpenApiModularMode_ReturnsRemoteComponentRefs()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "ClusterAdmin");

        var response = await client.GetAsync("/odata/v4/$openapi?domain=finance&mode=modular");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);

        var json = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);
        var schemas = doc.RootElement.GetProperty("components").GetProperty("schemas");

        var firstSchema = schemas.EnumerateObject().First();
        firstSchema.Value.TryGetProperty("$ref", out var refProp).ShouldBeTrue();
        refProp.GetString().ShouldStartWith("/odata/v4/$openapi?domain=finance&schema=");
    }

    [Fact]
    public async Task OpenApiEntitySchemaEndpoint_Returns200WithEntitySchema()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "ClusterAdmin");

        var response = await client.GetAsync("/odata/v4/$openapi?domain=finance&schema=dbo&table=finance_table_1");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("application/json");

        var json = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("type").GetString().ShouldBe("object");
        doc.RootElement.GetProperty("properties").EnumerateObject().Any().ShouldBeTrue();
    }

    [Fact]
    public async Task OpenApiEndpoints_WhenAnonymous_RequireAuthorization()
    {
        var anonymousClient = _factory.CreateClient();

        // 1. Root OpenAPI
        var openApiResponse = await anonymousClient.GetAsync("/odata/v4/$openapi");
        openApiResponse.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // 2. OpenAPI Index
        var indexResponse = await anonymousClient.GetAsync("/api/v1/openapi");
        indexResponse.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // 3. Domain OpenAPI
        var domainResponse = await anonymousClient.GetAsync("/odata/v4/$openapi?domain=finance");
        domainResponse.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // 4. Standalone Schema
        var schemaResponse = await anonymousClient.GetAsync("/odata/v4/$openapi?domain=finance&schema=dbo&table=finance_table_1");
        schemaResponse.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    public sealed class SwitchesOffFixture : IntegrationHost<SwitchesOffFixture>
    {
        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("OpenApiSwitchesOffTests"),
                ["Gateway:OData:Enabled"] = "false",
                ["Gateway:GraphQL:AppScopedTrustedDocuments:Enabled"] = "false",
            });
        }
    }

    private HttpClient Client(string roles)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
        return client;
    }

    [Fact]
    public async Task AdminJson_Admin_Returns200WithWeakETag_And304OnRevalidation()
    {
        var client = Client("ClusterAdmin");
        var response = await client.GetAsync("/api/v1/openapi/admin.json");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var tag = response.Headers.ETag!.ToString();
        tag.ShouldStartWith("W/\"");
        response.Headers.CacheControl!.Private.ShouldBeTrue();

        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("paths").EnumerateObject().ShouldNotContain(p => p.Name.StartsWith("/api/v1/dev", System.StringComparison.Ordinal));

        var revalidate = new HttpRequestMessage(HttpMethod.Get, "/api/v1/openapi/admin.json");
        revalidate.Headers.TryAddWithoutValidation("If-None-Match", tag);
        (await client.SendAsync(revalidate)).StatusCode.ShouldBe(HttpStatusCode.NotModified);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task AdminJson_ForwardAuthAndPathVariants_Fail_Closed()
    {
        // SEC-1626-7, SEC-1626-8
        var anonymous = _factory.CreateClient();
        var governanceAdmin = Client("GovernanceAdmin");

        // The in-memory test server refuses an encoded NUL while it builds the request path (Kestrel answers 400); either way it never serves the document.
        var nulPath = "/api/v1/openapi/admin.json%00";
        try
        {
            using var nulResponse = await anonymous.GetAsync(nulPath);
            ((int)nulResponse.StatusCode).ShouldBeOneOf(400, 401, 403, 404);
            using var adminNulResponse = await governanceAdmin.GetAsync(nulPath);
            adminNulResponse.StatusCode.ShouldNotBe(HttpStatusCode.OK);
        }
        catch (System.InvalidOperationException)
        {
            // Rejected before the pipeline: nothing was served.
        }

        foreach (var path in new[] { "/api/v1/openapi/admin.json", "/api/v1/openapi/admin.json/", "/api/v1/openapi/ADMIN.JSON", "/api/v1/openapi/..%2fadmin.json", "/api/v1/openapi//admin.json" })
        {
            ((int)(await anonymous.GetAsync(path)).StatusCode).ShouldBeOneOf(401, 403, 404);
            (await anonymous.GetAsync(path)).StatusCode.ShouldNotBe(HttpStatusCode.OK, path);
            (await governanceAdmin.GetAsync(path)).StatusCode.ShouldNotBe(HttpStatusCode.OK, path);
        }

        (await anonymous.GetAsync("/api/v1/openapi/admin.json")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await governanceAdmin.GetAsync("/api/v1/openapi/admin.json")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        var forwarded = _factory.CreateClient();
        forwarded.DefaultRequestHeaders.Add("X-Forwarded-User", "admin");
        forwarded.DefaultRequestHeaders.Add("X-Forwarded-Groups", "ClusterAdmin");
        (await forwarded.GetAsync("/api/v1/openapi/admin.json")).StatusCode.ShouldNotBe(HttpStatusCode.OK);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task AdminJson_OmitsRoutes_WhenSwitchesOff()
    {
        // SEC-1626-9, SEC-1626-10: the document is built from the live routes of this host.
        var client = _switchesOff.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "ClusterAdmin");

        var response = await client.GetAsync("/api/v1/openapi/admin.json");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var paths = doc.RootElement.GetProperty("paths").EnumerateObject().Select(p => p.Name).ToList();
        paths.ShouldNotContain(p => p.StartsWith("/api/v1/admin/trusted-documents", System.StringComparison.Ordinal));
        paths.ShouldNotContain(p => p.StartsWith("/api/v1/dev", System.StringComparison.Ordinal));

        var index = await client.GetStringAsync("/api/v1/openapi");
        index.ShouldNotContain("$openapi");
        index.ShouldContain("/api/v1/openapi/admin.json");
    }

    [Fact]
    public async Task OldIndexPath_IsAnUnknownDocument_For_Admin()
    {
        (await Client("ClusterAdmin").GetAsync("/api/v1/openapi/index")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }
}
