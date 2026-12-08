namespace Autheris.Tests.Integration.Security;

using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Autheris.Tests.Common.Hosting;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using Autheris.Tests.Integration.Governance;

[Trait("Category", "Security")]
public sealed class ReleaseSurfaceTests : IClassFixture<ReleaseSurfaceTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    public ReleaseSurfaceTests(HostFixture factory)
    {
        _factory = factory;
    }

    public sealed class HostFixture : IntegrationHost
    {
        private readonly string _tempDbPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"gov-ReleaseSurfaceTests-{Guid.NewGuid():N}.db");
        private readonly string _tempAnchorPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "anchor-" + Guid.NewGuid().ToString("N"));

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Production");
            builder.UseSetting("Gateway:Hosting:AllowedHosts:0", "localhost");
            builder.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
            builder.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.WithVerifiedTls(GovernanceTestDatabase.CreateStable(_tempDbPath)));
            builder.UseSetting("Gateway:GovernanceDb:AuditHmacKeyVaultRef", "audit-hmac-key");
            builder.UseSetting("Gateway:GovernanceDb:AuditHmacKey", "0123456789012345678901234567890123456789");
            builder.UseSetting("Gateway:DataMasking:HmacSecretKeyVaultRef", "kv://masking-hmac");
            builder.UseSetting("Gateway:Audit:ChainAnchorPath", _tempAnchorPath);
            builder.UseSetting("Gateway:RestApi:BulkStream:SigningKey", "0123456789012345678901234567890123456789");
            builder.UseSetting("Gateway:Governance:GrantRecords:SigningKey", GovernanceStoreFactory.GrantSigningKeyPem);
            builder.UseSetting("Gateway:DuckDbOlap:MemoryBudgetBytes", "2147483648");
            // Mode=Direct requires one enabled direct scheme outside Development.
            builder.UseSetting("Gateway:Authentication:Adfs:Enabled", "true");
            builder.UseSetting("Gateway:Authentication:Adfs:Authority", "https://adfs.example.test/adfs");
            builder.UseSetting("Gateway:Authentication:Adfs:Audience", "api://autheris");
            builder.UseSetting("Gateway:Authentication:Adfs:AllowedClientIds:0", "autheris-test-client");
            builder.ConfigureServices(services => services.PostConfigure<Autheris.Domain.Options.Security.IdentityRealmsOptions>(options =>
                options.Realms["adfs-release"] = new Autheris.Domain.Options.Security.IdentityRealmConfigOptions
                {
                    Kind = Autheris.Domain.Identity.IdentityRealmKind.Adfs,
                    FixedTenantId = "tenant_release",
                    Provisioning = Autheris.Domain.Identity.RealmProvisioningMode.None
                }));
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            Npgsql.NpgsqlConnection.ClearAllPools();
            try { if (System.IO.File.Exists(_tempDbPath)) System.IO.File.Delete(_tempDbPath); } catch { }
            try { if (System.IO.File.Exists(_tempAnchorPath)) System.IO.File.Delete(_tempAnchorPath); } catch { }
        }
    }

    [Theory]
    [InlineData("GET", "/api/v1/dev/info")]
    [InlineData("GET", "/api/v1/dev/personas")]
    [InlineData("GET", "/api/v1/dev/login/admin")]
    public async Task Dev_endpoints_absent_outside_development(string method, string path)
    {
        using var client = _factory.CreateClient();
        var response = await client.SendAsync(new HttpRequestMessage(new HttpMethod(method), path));
        response.StatusCode.ShouldBe(HttpStatusCode.NotFound, $"Endpoint {method} {path} must return 404 in Production");
    }

    [Fact]
    public void EndpointDataSource_DoesNotContain_DevEndpoints_InProduction()
    {
        using var client = _factory.CreateClient();
        var dataSource = _factory.Services.GetRequiredService<EndpointDataSource>();
        var routes = dataSource.Endpoints.OfType<RouteEndpoint>().ToList();
        routes.Count.ShouldBeGreaterThan(100, "The production host must map its routes, otherwise the dev prefix filter proves nothing.");
        routes.ShouldContain(e => (e.RoutePattern.RawText ?? "").StartsWith(Autheris.Domain.Common.ApiRoutes.V1 + "/", StringComparison.OrdinalIgnoreCase));
        var devEndpoints = routes
            .Where(e => (e.RoutePattern.RawText ?? "").StartsWith(Autheris.Domain.Common.ApiRoutes.Dev, StringComparison.OrdinalIgnoreCase))
            .ToList();

        devEndpoints.ShouldBeEmpty("No /api/v1/dev/* routes should be mapped in Production");
    }
}
