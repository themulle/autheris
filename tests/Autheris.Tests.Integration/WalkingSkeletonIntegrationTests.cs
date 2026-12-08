using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;

namespace Autheris.Tests.Integration;

public class WalkingSkeletonIntegrationTests : IClassFixture<WalkingSkeletonIntegrationTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    public WalkingSkeletonIntegrationTests(HostFixture factory)
    {
        _factory = factory;
    }

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            base.ConfigureWebHost(builder);
            builder.UseSyntheticSqlData();
        }

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Tenancy:DefaultTenantId"] = Autheris.Tests.Common.TestTenants.Default.Value,
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("WalkingSkeletonIntegrationTests"),
                ["Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit"] = "500",
                // the seeded domains double as their logical sources; a source that is not enabled is denied (issue #1640)
                ["Gateway:DataSources:Allowlist:0"] = "finance",
                ["Gateway:DataSources:Allowlist:1"] = "sales",
            });
        }
    }

    private HttpClient CreateClient(bool antiCsrf = true)
    {
        var client = _factory.CreateClient();
        if (antiCsrf)
        {
            client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        }
        return client;
    }

    [Fact]
    public async Task HealthLiveProbe_Returns200Ok()
    {
        var client = CreateClient();
        var response = await client.GetAsync("/health/live");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var content = await response.Content.ReadAsStringAsync();
        content.ShouldContain("LIVE");
    }

    [Fact]
    public async Task HealthReadyProbe_Returns200Ok_Initially()
    {
        var client = CreateClient();
        var response = await client.GetAsync("/health/ready");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var content = await response.Content.ReadAsStringAsync();
        content.ShouldContain("READY");
    }

    [Fact]
    public async Task TrafficDrain_WhenDrainingInitiated_HealthReadyReturns503_WhileLiveRemains200()
    {
        // Custom factory for isolated drain testing
        using var isolatedFactory = _factory.WithWebHostBuilder(_ => { });
        var controller = isolatedFactory.Services.GetRequiredService<ITrafficDrainController>();
        var client = isolatedFactory.CreateClient();

        // 1. Initially ready
        var initialReady = await client.GetAsync("/health/ready");
        initialReady.StatusCode.ShouldBe(HttpStatusCode.OK);

        // 2. Initiate shutdown (Phase 1 & 2 of NF-HA-01)
        controller.InitiateGracefulShutdown();

        // 3. /health/ready immediately turns to 503 Service Unavailable
        var drainingReady = await client.GetAsync("/health/ready");
        drainingReady.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);

        // 4. /health/live still returns 200 OK
        var liveResponse = await client.GetAsync("/health/live");
        liveResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task GraphQLQuery_WithoutConsent_ReturnsForbidden()
    {
        var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-NO-ACCESS-USER");

        var query = new
        {
            query = @"query { table(domain: ""finance"", name: ""finance_table_1"") { tableName totalCount jsonRows } }"
        };

        var response = await client.PostAsJsonAsync("/graphql", query);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        body.ShouldContain("FORBIDDEN");
        body.ShouldContain("Zero Trust");
    }

    [Fact]
    public async Task GraphQLQuery_WithConsent_ReturnsData_AndMasksSensitiveColumns()
    {
        var userSid = new Sid("S-1-5-21-FINANCE-READER-1");
        var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", userSid.Value);

        // Seed an active consent for this user on finance.dbo.finance_table_1
        using (var scope = _factory.Services.CreateScope())
        {
            var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
            var meta = await repo.GetTableMetadataAsync(new TableIdentifier("finance", "dbo", "finance_table_1"));
            meta.ShouldNotBeNull();

            var consent = new Consent
            {
                TenantId = Autheris.Tests.Common.TestTenants.Default,
                TableId = meta.Table.Id,
                TableIdentifier = meta.Identifier,
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = userSid,
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(30),
                ColumnRules = new[]
                {
                    new ConsentColumnRule { ColumnName = "email", AccessLevel = ColumnAccessLevel.Mask }
                }
            };
            await repo.CreateConsentAsync(consent);
        }

        var query = new
        {
            query = @"query { table(domain: ""finance"", name: ""finance_table_1"", first: 5) { tableName totalCount jsonRows } }"
        };

        var response = await client.PostAsJsonAsync("/graphql", query);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);

        var body = await response.Content.ReadAsStringAsync();
        body.ShouldNotContain("FORBIDDEN");
        body.ShouldContain("finance.dbo.finance_table_1");
        body.ShouldContain("totalCount");
        body.ShouldContain("jsonRows");
        // Verify email column was masked with SQL-parity constant redaction
        using (var doc = JsonDocument.Parse(body))
        {
            var jsonRows = doc.RootElement.GetProperty("data").GetProperty("table").GetProperty("jsonRows");
            jsonRows.GetArrayLength().ShouldBeGreaterThan(0);
            foreach (var rowElement in jsonRows.EnumerateArray())
            {
                using var rowDoc = JsonDocument.Parse(rowElement.GetString()!);
                rowDoc.RootElement.GetProperty("email").GetString().ShouldBe("***");
            }
        }
        body.ShouldNotContain("user1@corp.local");
        body.ShouldNotContain("@corp.local");
    }

    [Fact]
    public async Task GraphQLRequestThenRestApprove_LifecycleFlow()
    {
        var requesterSid = new Sid("S-1-5-21-AUDITOR-99");
        var approverSid = new Sid("S-1-5-21-DATAOWNER-APPROVER");

        // #1009: an unassigned table is OnRequest and cannot be requested without a catalog grant; the lifecycle uses a table of an Open domain.
        await OpenDomainSeeder.AssignToOpenDomainAsync(
            _factory.Services, Autheris.Tests.Common.TestTenants.Default, new TableIdentifier("sales", "dbo", "sales_table_1"));

        var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", requesterSid.Value);

        // 1. Submit access request
        var requestMutation = new
        {
            query = @"mutation {
                requestTableAccess(
                    domain: ""sales"",
                    schema: ""dbo"",
                    tableName: ""sales_table_1"",
                    justification: ""Auditing 2026 sales pipeline"",
                    durationDays: 14,
                    idempotencyKey: ""key-req-001""
                ) {
                    requestId
                    status
                    message
                }
            }"
        };

        var reqResponse = await client.PostAsJsonAsync("/graphql", requestMutation);
        reqResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
        var reqBody = await reqResponse.Content.ReadAsStringAsync();
        reqBody.ShouldContain("requestId");
        reqBody.ShouldContain("PENDING");

        using var doc = JsonDocument.Parse(reqBody);
        var requestId = doc.RootElement
            .GetProperty("data")
            .GetProperty("requestTableAccess")
            .GetProperty("requestId")
            .GetGuid();

        // 2. A governance administrator decides through the REST decision endpoint (GraphQL has no decide surface).
        var approverClient = CreateClient();
        approverClient.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-GOVADMIN-APPROVER");
        approverClient.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");
        approverClient.DefaultRequestHeaders.Add("Idempotency-Key", "key-appr-001");

        var apprResponse = await approverClient.PostAsJsonAsync(
            $"/api/v1/consents/requests/{requestId}/decision",
            new { action = "APPROVE", expectedVersion = 1 });
        apprResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
        var apprBody = await apprResponse.Content.ReadAsStringAsync();
        apprBody.ShouldContain("APPROVED");

        // 3. Requester now queries sales_table_1 -> Access Allowed!
        var query = new
        {
            query = @"query { table(domain: ""sales"", name: ""sales_table_1"", first: 3) { tableName totalCount } }"
        };

        var finalResponse = await client.PostAsJsonAsync("/graphql", query);
        finalResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
        var finalBody = await finalResponse.Content.ReadAsStringAsync();
        finalBody.ShouldNotContain("FORBIDDEN");
        finalBody.ShouldContain("sales.dbo.sales_table_1");
    }

    [Fact]
    public async Task GraphQL_AnonymousRequest_ReturnsUnauthorizedChallenge()
    {
        // Finding 14: Anonymous requests without authentication header must receive HTTP 401 Unauthorized
        var client = CreateClient();
        // Send request WITHOUT X-Test-User-Sid or auth header
        var query = new
        {
            query = @"query { catalog { tableName } }"
        };

        var response = await client.PostAsJsonAsync("/graphql", query);
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ForbiddenPolicy_NonDevEnvironment_OmitsRolesAndTenant()
    {
        // The test auth handler only runs in Development, so verbose errors are switched off to select the production handler.
        using var factory = _factory.WithWebHostBuilder(builder =>
            builder.UseSetting("Gateway:Dev:VerboseErrors", "false"));
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-READER-FORBIDDEN");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");

        var response = await client.PostAsync("/api/v1/docs/sync", null);

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("application/problem+json");
        var raw = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(raw);
        doc.RootElement.GetProperty("code").GetString().ShouldBe("ACCESS_DENIED");
        doc.RootElement.GetProperty("requiredPolicy").GetString().ShouldBe(Autheris.Api.Security.GatewayPolicies.ClusterAdmin);
        doc.RootElement.TryGetProperty("roles", out _).ShouldBeFalse();
        doc.RootElement.TryGetProperty("tenant", out _).ShouldBeFalse();
        doc.RootElement.TryGetProperty("user", out _).ShouldBeFalse();
        raw.ShouldNotContain("READER-FORBIDDEN");
        raw.ShouldNotContain("Reader");
    }

    [Fact]
    public void Startup_WhenEnvironmentIsStaging_AndTestAuthEnabled_ThrowsValidationException()
    {
        // Finding 2 & 23: TestAuthHandler must NEVER be allowed outside of Development environment
        using var stagingFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Staging");
            builder.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
        });

        // Building the host or creating client must throw OptionsValidationException
        Should.Throw<Exception>(() =>
        {
            stagingFactory.CreateClient();
        });
    }

    [Fact]
    public void Startup_WhenConfigurationViolatesDataAnnotations_ThrowsValidationException()
    {
        // Finding 1: Configuration validation must not be bypassed by imperative Get<GatewayOptions>()
        using var invalidFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Gateway:Caching:L1MemoryCache:SizeLimitMb", "8"); // [Range(16, 4096)]
        });

        var ex = Should.Throw<Exception>(() =>
        {
            invalidFactory.CreateClient();
        });

        ex.Message.ShouldContain("SizeLimitMb");
    }

    [Fact]
    public async Task GraphQL_PostWithoutAntiCsrfHeader_ReturnsBadRequestOrForbidden()
    {
        // Finding E: CSRF Protection on GraphQL endpoint requires custom preflight header
        var client = CreateClient(antiCsrf: false);
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-USER-CSRF");
        // Deliberately omit GraphQL-Preflight or X-Requested-With header

        var query = new
        {
            query = @"mutation { reloadSchema }"
        };

        var response = await client.PostAsJsonAsync("/graphql", query);
        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var body = await response.Content.ReadAsStringAsync();
        body.ShouldContain("CSRF");
    }

    [Fact]
    public async Task GraphQL_PostWithUntrustedOrigin_ReturnsForbidden()
    {
        // Finding 6: Untrusted Origin/Referer headers must be rejected with HTTP 403 Forbidden
        var client = CreateClient(antiCsrf: true);
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-USER-CSRF-ORIGIN");
        client.DefaultRequestHeaders.Add("Origin", "https://malicious-attacker.com");

        var query = new
        {
            query = @"query { catalog { tableName } }"
        };

        var response = await client.PostAsJsonAsync("/graphql", query);
        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var body = await response.Content.ReadAsStringAsync();
        body.ShouldContain("Origin");
    }

    [Fact]
    public async Task GraphQL_PostWithTrustedOrigin_Succeeds()
    {
        using var customFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Gateway:GraphQL:TrustedOrigins:0", "https://trusted-portal.corp.local");
        });
        var client = customFactory.CreateClient();
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-USER-CSRF-ORIGIN");
        client.DefaultRequestHeaders.Add("Origin", "https://trusted-portal.corp.local");

        var query = new
        {
            query = @"query { catalog { tableName } }"
        };

        var response = await client.PostAsJsonAsync("/graphql", query);
        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, customMessage: body);
    }

    [Fact]
    public async Task TrinoStatement_PostWithBrowserIndicatorsAndNoCsrfHeader_ReturnsBadRequest()
    {
        // SG-07: POST /v1/statement with browser indicators (Origin, Cookie, Sec-Fetch-Site) must require CSRF preflight header
        var client = CreateClient(antiCsrf: false);
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-USER-CSRF-TRINO");
        client.DefaultRequestHeaders.Add("Origin", "https://malicious-site.com");

        var response = await client.PostAsync("/v1/statement", new StringContent("SELECT 1", System.Text.Encoding.UTF8, "text/plain"));
        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var body = await response.Content.ReadAsStringAsync();
        body.ShouldContain("CSRF");
    }

    [Fact]
    public void ReverseProxy_WhenConfiguredWithKnownNetworks_SetsUpForwardedHeadersCorrectly()
    {
        using var customFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Gateway:ReverseProxy:Enabled", "true");
            builder.UseSetting("Gateway:ReverseProxy:KnownNetworks:0", "10.0.0.0/8");
            builder.UseSetting("Gateway:ReverseProxy:KnownNetworks:1", "192.168.1.0/24");
            builder.UseSetting("Gateway:ReverseProxy:KnownProxies:0", "172.16.0.1");
        });

        // Trigger host build
        _ = customFactory.CreateClient();

        var fwdOptions = customFactory.Services.GetRequiredService<IOptions<ForwardedHeadersOptions>>().Value;

        fwdOptions.KnownIPNetworks.ShouldContain(net => net.BaseAddress.ToString() == "10.0.0.0" && net.PrefixLength == 8);
        fwdOptions.KnownIPNetworks.ShouldContain(net => net.BaseAddress.ToString() == "192.168.1.0" && net.PrefixLength == 24);
        fwdOptions.KnownProxies.ShouldContain(ip => ip.ToString() == "172.16.0.1");

        // A configured list replaces the loopback default entirely: the default entries must be absent.
        fwdOptions.KnownIPNetworks.ShouldNotContain(net => net.BaseAddress.ToString() == "127.0.0.1" && net.PrefixLength == 32);
        fwdOptions.KnownIPNetworks.ShouldNotContain(net => net.BaseAddress.ToString() == "::1" && net.PrefixLength == 128);
    }

    [Fact]
    public void Startup_WithExplicitlyEmptySystemMetricsRoles_FailsLoudly()
    {
        using var customFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Gateway:SystemMetrics:AllowedRoles", "");
        });

        var ex = Should.Throw<Exception>(() => customFactory.CreateClient());

        ex.ToString().ShouldContain("Gateway:SystemMetrics:AllowedRoles");
    }

    [Fact]
    public async Task BasicAuth_LoginEndpoint_WithValidCredentials_Returns200AndUserInfo()
    {
        using var customFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Gateway:Authentication:BasicAuth:Enabled", "true");
            builder.UseSetting("Gateway:Authentication:BasicAuth:Realm", "TestRealm");
            builder.UseSetting("Gateway:Authentication:BasicAuth:Users:0:Username", "testadmin");
            builder.UseSetting("Gateway:Authentication:BasicAuth:Users:0:Password", "Password123!");
            builder.UseSetting("Gateway:Authentication:BasicAuth:Users:0:Sid", "S-1-5-21-999-1000-1001");
            builder.UseSetting("Gateway:Authentication:BasicAuth:Users:0:Roles:0", "GovernanceAdmin");
            builder.UseSetting("Gateway:Authentication:BasicAuth:Users:0:GroupSids:0", "S-1-5-21-999-1000-1002");
        });

        var client = customFactory.CreateClient();
        var credentials = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("testadmin:Password123!"));
        client.DefaultRequestHeaders.Add("Authorization", $"Basic {credentials}");

        var response = await client.PostAsync("/api/v1/auth/login", null);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        json.GetProperty("authenticated").GetBoolean().ShouldBeTrue();
        json.GetProperty("user").GetString().ShouldBe("testadmin");
        json.GetProperty("sid").GetString().ShouldBe("S-1-5-21-999-1000-1001");
    }

    [Fact]
    public async Task BasicAuth_LoginEndpoint_WithInvalidCredentials_Returns401Unauthorized()
    {
        using var customFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Gateway:Authentication:BasicAuth:Enabled", "true");
            builder.UseSetting("Gateway:Authentication:BasicAuth:Users:0:Username", "testadmin");
            builder.UseSetting("Gateway:Authentication:BasicAuth:Users:0:Password", "Password123!");
        });

        var client = customFactory.CreateClient();
        var credentials = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("testadmin:WrongPassword"));
        client.DefaultRequestHeaders.Add("Authorization", $"Basic {credentials}");

        var response = await client.GetAsync("/api/v1/auth/login");

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ForwardAuth_TraefikHeaders_AuthenticatesSuccessfully()
    {
        using var customFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Gateway:Authentication:Mode", "Upstream");
            builder.UseSetting("Gateway:Authentication:ForwardAuth:Enabled", "true");
            builder.UseSetting("Gateway:Authentication:ForwardAuth:RequireTrustedProxy", "true");
            builder.UseSetting("Gateway:Authentication:ForwardAuth:TrustedProxies:0", "127.0.0.1");
            builder.ConfigureServices(services => services.PostConfigure<Autheris.Domain.Options.Security.IdentityRealmsOptions>(options =>
                options.Realms["forward-auth-test"] = new Autheris.Domain.Options.Security.IdentityRealmConfigOptions
                {
                    Kind = Autheris.Domain.Identity.IdentityRealmKind.ForwardAuth,
                    Provisioning = Autheris.Domain.Identity.RealmProvisioningMode.None
                }));
        });

        var client = customFactory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Forwarded-User", "traefik_k8s_user");
        client.DefaultRequestHeaders.Add("X-Forwarded-Roles", "FinanceReader");
        client.DefaultRequestHeaders.Add("X-Forwarded-Groups", "S-1-5-21-TRAEFIK-GRP");

        var response = await client.GetAsync("/api/v1/auth/login");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        json.GetProperty("authenticated").GetBoolean().ShouldBeTrue();
        json.GetProperty("user").GetString().ShouldBe("traefik_k8s_user");
        json.GetProperty("sid").GetString().ShouldBe("S-1-5-21-FORWARD-USR-traefik_k8s_user");
    }
}


