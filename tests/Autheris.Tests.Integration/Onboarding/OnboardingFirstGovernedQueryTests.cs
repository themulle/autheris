namespace Autheris.Tests.Integration.Onboarding;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// The onboarding reference flow end to end: register a SQL source through configuration, push catalog metadata, make the dataset
/// requestable, prove the deny before consent, request, approve as a different person and run the first governed query. Every step is
/// a plain HTTP call with the test authentication handler; nothing is written to the governance store directly and no consent check is
/// bypassed.
/// </summary>
public sealed class OnboardingFirstGovernedQueryTests : IClassFixture<OnboardingFirstGovernedQueryTests.HostFixture>
{
    // Mirrors docs/onboarding-first-governed-query.md step by step; change both together.
    private const string CatalogDefinitionRoute = "/api/v1/catalog/datasets/shop.main.orders/definition";
    private const string DomainsRoute = "/api/v1/governance/domains";
    private const string DomainTablesSuffix = "/tables";
    private const string ConsentRequestsRoute = "/api/v1/consents/requests";
    private const string DecisionSuffix = "/decision";
    private const string DataRoute = "/api/v1/data/shop/main/orders";

    private const string DefinitionPayload = """{"schemaVersion":1,"dataSource":"shop","kind":"table","columns":[{"name":"id","nativeType":"integer"},{"name":"customer","nativeType":"text"},{"name":"amount","nativeType":"numeric(10,2)"}],"primaryKey":["id"]}""";
    private const string DomainPayload = """{"name":"shop","visibility":"Open"}""";
    private const string AssignPayload = """{"datasetIds":["shop.main.orders"]}""";
    private const string ConsentPayload = """{"kind":"data","objectId":"shop.main.orders","justification":"Onboarding: first governed query","durationDays":7}""";
    private const string DecisionIdempotencyKey = "onb-decision-1";

    private const string AdminSid = "S-1-5-21-ONB-GOVADMIN";
    private const string ConsumerSid = "S-1-5-21-ONB-CONSUMER";

    private readonly HostFixture _factory;

    public OnboardingFirstGovernedQueryTests(HostFixture factory) => _factory = factory;

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        private readonly string _sourceConnection;

        public HostFixture()
        {
            _sourceConnection = PostgresDataSource.Create(
                "onboarding",
                "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, amount NUMERIC(10,2)); INSERT INTO orders VALUES (1,'a',10.00),(2,'b',20.00),(3,'c',30.00);");
        }

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Tenancy:DefaultTenantId"] = TestTenants.Default.Value,
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create(nameof(OnboardingFirstGovernedQueryTests)),
                ["Gateway:DataSources:Connections:shop:Provider"] = "PostgreSql",
                ["Gateway:DataSources:Connections:shop:ConnectionString"] = _sourceConnection,
                ["Gateway:DataSources:Connections:shop:DefaultSchema"] = PostgresDataSource.Schema,
                ["Gateway:DataSources:Allowlist:0"] = "shop",
                ["Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit"] = "500",
            });
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            NpgsqlConnection.ClearAllPools();
        }
    }

    private HttpClient CreateClient(string sid, string roles)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", sid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
        client.DefaultRequestHeaders.Add("X-Test-Tenant", TestTenants.DefaultId);
        return client;
    }

    private static StringContent Json(string payload) => new(payload, Encoding.UTF8, "application/json");

    private static async Task<(HttpStatusCode Status, string Body, bool Replayed)> SendAsync(HttpClient client, HttpMethod method, string route, string? payload = null, string? idempotencyKey = null)
    {
        using var request = new HttpRequestMessage(method, route);
        if (payload is not null)
        {
            request.Content = Json(payload);
        }

        if (idempotencyKey is not null)
        {
            request.Headers.Add("Idempotency-Key", idempotencyKey);
        }

        using var response = await client.SendAsync(request);
        return (response.StatusCode, await response.Content.ReadAsStringAsync(), response.Headers.Contains("Idempotent-Replayed"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OnboardingFlow_PushCatalogRequestApproveQuery_DeniesBeforeApprovalAndAllowsAfter()
    {
        using var admin = CreateClient(AdminSid, "GovernanceAdmin,GOVERNANCE_ADMIN");
        using var consumer = CreateClient(ConsumerSid, "Consumer");

        // S1: push the catalog metadata of the dataset (admin).
        var s1 = await SendAsync(admin, HttpMethod.Put, CatalogDefinitionRoute, DefinitionPayload);
        s1.Status.ShouldBe(HttpStatusCode.OK, s1.Body);
        using (var doc = JsonDocument.Parse(s1.Body))
        {
            doc.RootElement.GetProperty("status").GetString().ShouldBe("SAVED");
            doc.RootElement.GetProperty("datasetId").GetString().ShouldBe("shop.main.orders");
        }

        // S2: create an Open governance domain (admin).
        var s2 = await SendAsync(admin, HttpMethod.Post, DomainsRoute, DomainPayload);
        s2.Status.ShouldBe(HttpStatusCode.Created, s2.Body);
        Guid domainId;
        using (var doc = JsonDocument.Parse(s2.Body))
        {
            domainId = doc.RootElement.GetProperty("id").GetGuid();
        }

        // S3: assign the dataset to the domain (admin).
        var s3 = await SendAsync(admin, HttpMethod.Put, $"{DomainsRoute}/{domainId:D}{DomainTablesSuffix}", AssignPayload);
        s3.Status.ShouldBe(HttpStatusCode.OK, s3.Body);
        using (var doc = JsonDocument.Parse(s3.Body))
        {
            doc.RootElement.GetProperty("assignedCount").GetInt32().ShouldBe(1);
        }

        // The consumer cannot use the admin routes S1 to S3.
        (await SendAsync(consumer, HttpMethod.Put, CatalogDefinitionRoute, DefinitionPayload)).Status.ShouldBe(HttpStatusCode.Forbidden);
        (await SendAsync(consumer, HttpMethod.Post, DomainsRoute, DomainPayload)).Status.ShouldBe(HttpStatusCode.Forbidden);
        (await SendAsync(consumer, HttpMethod.Put, $"{DomainsRoute}/{domainId:D}{DomainTablesSuffix}", AssignPayload)).Status.ShouldBe(HttpStatusCode.Forbidden);

        // S4: deny before consent. Exactly 403 and no row data.
        var s4 = await SendAsync(consumer, HttpMethod.Get, DataRoute);
        s4.Status.ShouldBe(HttpStatusCode.Forbidden, s4.Body);
        s4.Body.ShouldNotContain("\"data\"");
        using (var doc = JsonDocument.Parse(s4.Body))
        {
            // A consent denial, not a configuration denial of the source.
            doc.RootElement.GetProperty("code").GetString().ShouldBe("ACCESS_DENIED", s4.Body);
        }

        // S5: the consumer requests access.
        var s5 = await SendAsync(consumer, HttpMethod.Post, ConsentRequestsRoute, ConsentPayload);
        s5.Status.ShouldBe(HttpStatusCode.Created, s5.Body);
        Guid requestId;
        int version;
        using (var doc = JsonDocument.Parse(s5.Body))
        {
            doc.RootElement.GetProperty("status").GetString().ShouldBe("PENDING");
            requestId = doc.RootElement.GetProperty("id").GetGuid();
            version = doc.RootElement.GetProperty("version").GetInt32();
        }

        var decisionRoute = $"{ConsentRequestsRoute}/{requestId:D}{DecisionSuffix}";
        var decisionPayload = $$"""{"action":"APPROVE","expectedVersion":{{version}}}""";

        // The requester cannot approve its own request; the request stays pending (the admin decision below still matches the version).
        var selfApproval = await SendAsync(consumer, HttpMethod.Post, decisionRoute, decisionPayload, "onb-self-1");
        selfApproval.Status.ShouldBe(HttpStatusCode.Forbidden, selfApproval.Body);
        (await SendAsync(consumer, HttpMethod.Get, DataRoute)).Status.ShouldBe(HttpStatusCode.Forbidden);

        // S6: a different person (admin) approves, with an idempotency key.
        var s6 = await SendAsync(admin, HttpMethod.Post, decisionRoute, decisionPayload, DecisionIdempotencyKey);
        s6.Status.ShouldBe(HttpStatusCode.OK, s6.Body);
        s6.Body.ShouldContain("APPROVED");

        // A replay with the same key returns the same decision and creates no second grant.
        var replay = await SendAsync(admin, HttpMethod.Post, decisionRoute, decisionPayload, DecisionIdempotencyKey);
        replay.Status.ShouldBe(HttpStatusCode.OK, replay.Body);
        replay.Replayed.ShouldBeTrue();
        s6.Replayed.ShouldBeFalse();
        replay.Body.ShouldContain("APPROVED");
        replay.Body.ShouldContain(requestId.ToString("D"));

        // S7: the first governed query succeeds only after the approval.
        var s7 = await SendAsync(consumer, HttpMethod.Get, DataRoute + "?orderBy=id");
        s7.Body.ShouldNotContain("SQL_POLICY_DENIED");
        s7.Status.ShouldBe(HttpStatusCode.OK, s7.Body);
        using (var doc = JsonDocument.Parse(s7.Body))
        {
            doc.RootElement.GetProperty("data").GetArrayLength().ShouldBe(3);
        }
    }
}
