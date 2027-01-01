namespace Autheris.Tests.Integration.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// SHOW FUNCTIONS over POST /api/v1/sql and GET /api/v1/sql/functions on a real PostgreSQL source: visibility gate, one fixed denial for
/// unknown and invisible sources, ETag/304 ordering and the federated function refusal. Runs on GitHub Actions only.
/// </summary>
[Trait("Category", "Security")]
public sealed class WebSqlShowFunctionsIntegrationTests : IClassFixture<WebSqlShowFunctionsIntegrationTests.HostFixture>
{
    private const string Script = """
        CREATE TABLE public.orders (id INT, amount NUMERIC(12,2), created_at TIMESTAMPTZ);
        INSERT INTO public.orders VALUES (1, 10.5, now());
        """;

    private readonly HostFixture _fixture;

    public WebSqlShowFunctionsIntegrationTests(HostFixture fixture) => _fixture = fixture;

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        public HostFixture() => ConnectionString = PostgresDataSource.Create("showfn", Script, "public");

        public string ConnectionString { get; }

        public SemaphoreSlim SeedLock { get; } = new(1, 1);

        public bool Seeded { get; set; }

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:Insecure:danger_allow_anonymous_access"] = "true",
                ["Gateway:Insecure:danger_bypass_consent_checks"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("WebSqlShowFunctionsIntegrationTests"),
                ["Gateway:DataSources:Connections:alpha:Provider"] = "PostgreSql",
                ["Gateway:DataSources:Connections:alpha:DefaultSchema"] = "public",
                ["Gateway:DataSources:Connections:alpha:ConnectionString"] = ConnectionString,
                ["Gateway:DataSources:Connections:beta:Provider"] = "PostgreSql",
                ["Gateway:DataSources:Allowlist:0"] = "beta",
                ["Gateway:DataSources:Connections:beta:DefaultSchema"] = "public",
                ["Gateway:DataSources:Connections:beta:ConnectionString"] = ConnectionString,
                ["Gateway:WebSql:Enabled"] = "true",
                ["Gateway:WebSql:DefaultDataSourceName"] = "alpha",
                ["Gateway:WebSql:CrossSource:Enabled"] = "true",
                // Every request of the host comes from one address; the default pre-auth budget would answer 429 mid-test.
                ["Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit"] = "1000",
                // Federated statements are costed by the shared token bucket of the caller's tier; the default would run dry mid-class.
                ["Gateway:RateLimiting:PostAuthSidRateLimit:TokenBucketCapacity"] = "100000",
                ["Gateway:RateLimiting:PostAuthSidRateLimit:TokensPerSecond"] = "10000",
                ["Gateway:RateLimiting:ClientTiers:TierLimits:Standard:MaxTokensCapacity"] = "100000",
                ["Gateway:RateLimiting:ClientTiers:TierLimits:Standard:MaxCostPerQuery"] = "10000",
            });
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing)
            {
                NpgsqlConnection.ClearAllPools();
            }
        }
    }

    private HttpClient Client()
    {
        var client = _fixture.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", CallerSid);
        return client;
    }

    private const string CallerSid = "S-1-5-21-SHOWFN";

    // Catalog visibility (SHOW TABLES, discovery) is consent driven and ignores the consent bypass of the data path.
    private async Task RegisterAsync(IGovernanceRepository repo, string source, string table, bool active = true, string granteeSid = CallerSid)
    {
        var id = new TableIdentifier(source, "public", table);
        var tableId = Guid.NewGuid();
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = tableId, DisplayName = table, TableName = table, SchemaName = "public", SourceName = source, SourceType = "PostgreSql", IsActive = active },
            Identifier = id,
            Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }, new TableColumn { ColumnName = "amount", DataType = "decimal" }, new TableColumn { ColumnName = "created_at", DataType = "timestamp with time zone" }],
            ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor(),
            ColumnMaskingRules = new Dictionary<string, MaskingRule>()
        });
        var meta = await repo.GetTableMetadataAsync(id);
        await repo.CreateConsentAsync(new Consent
        {
            TableId = meta!.Table.Id,
            TableIdentifier = id,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(granteeSid),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = meta.Columns.Select(c => new ConsentColumnRule { ColumnName = c.ColumnName, AccessLevel = ColumnAccessLevel.Clear }).ToList()
        });
    }

    private async Task SeedAsync()
    {
        await _fixture.SeedLock.WaitAsync();
        try
        {
            if (_fixture.Seeded)
            {
                return;
            }

            using var scope = _fixture.Services.CreateScope();
            var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
            await RegisterAsync(repo, "alpha", "orders");
            await RegisterAsync(repo, "beta", "orders");
            await RegisterAsync(repo, "dormant", "orders", active: false);
            await RegisterAsync(repo, "unconsented", "orders", granteeSid: "S-1-5-21-SHOWFN-OTHER");
            _fixture.Seeded = true;
        }
        finally
        {
            _fixture.SeedLock.Release();
        }
    }

    private static async Task<(HttpStatusCode Status, string Body)> PostAsync(HttpClient client, string sql)
    {
        var response = await client.PostAsJsonAsync("/api/v1/sql", new { sql });
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    private static string Normalize(string body)
    {
        var node = JsonNode.Parse(body)!.AsObject();
        foreach (var key in new[] { "traceId", "correlationId", "instance" })
        {
            node.Remove(key);
        }

        return node.ToJsonString();
    }

    [Fact]
    public async Task Post_ShowFunctions_ForVisibleSource_ListsPostgreSqlFunctions()
    {
        await SeedAsync();

        var (status, body) = await PostAsync(Client(), "SHOW FUNCTIONS FROM alpha LIKE 'date_trunc'");

        status.ShouldBe(HttpStatusCode.OK);
        body.ShouldContain("date_trunc");
    }

    [Fact]
    public async Task Json_ReturnsFunctions_ThenNotModifiedOnMatchingEtag()
    {
        await SeedAsync();
        var client = Client();

        var first = await client.GetAsync("/api/v1/sql/functions?sources=alpha");
        first.StatusCode.ShouldBe(HttpStatusCode.OK);
        first.Headers.CacheControl!.ToString().ShouldContain("private");
        var etag = first.Headers.ETag!.ToString();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/sql/functions?sources=alpha");
        request.Headers.TryAddWithoutValidation("If-None-Match", etag);
        var second = await client.SendAsync(request);

        second.StatusCode.ShouldBe(HttpStatusCode.NotModified);
        (await second.Content.ReadAsStringAsync()).ShouldBeEmpty();
    }

    [Fact]
    public async Task Json_WithoutSources_ReturnsCoreOnly()
    {
        var json = JsonNode.Parse(await Client().GetStringAsync("/api/v1/sql/functions"))!;

        json["functions"]!.AsArray().ShouldAllBe(f => f!["scope"]!.GetValue<string>() == "core");
    }

    [Fact]
    public async Task DeniedSources_AreByteIdenticalAcrossPostAndJson_AndNeverNotModified()
    {
        await SeedAsync();
        var client = Client();
        var seeded = await client.GetAsync("/api/v1/sql/functions?sources=alpha");
        seeded.StatusCode.ShouldBe(HttpStatusCode.OK);
        var etag = seeded.Headers.ETag.ShouldNotBeNull().ToString();

        var bodies = new List<string>();
        foreach (var source in new[] { "nonexistent", "dormant", "unconsented" })
        {
            var post = await PostAsync(client, $"SHOW FUNCTIONS FROM {source}");
            post.Status.ShouldBe(HttpStatusCode.Forbidden, post.Body);
            bodies.Add(Normalize(post.Body));

            using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/sql/functions?sources={source}");
            request.Headers.TryAddWithoutValidation("If-None-Match", etag);
            var json = await client.SendAsync(request);
            json.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
            json.Headers.ETag.ShouldBeNull();
            json.Headers.CacheControl!.NoStore.ShouldBeTrue();
            bodies.Add(Normalize(await json.Content.ReadAsStringAsync()));
        }

        bodies.Distinct().Count().ShouldBe(1);
        bodies[0].ShouldContain("SQL_POLICY_DENIED");
        bodies[0].ShouldNotContain("nonexistent");
    }

    [Fact]
    public async Task FederatedStatement_RefusesSingleSourceFunction_WithFederatedReason()
    {
        await SeedAsync();
        var client = Client();

        // getdate is not part of the PostgreSQL or the federated set; count_if is permitted nowhere.
        var dialectOnly = await PostAsync(client, "SELECT getdate() AS v FROM alpha.public.orders a JOIN beta.public.orders b ON a.id = b.id");
        var unknown = await PostAsync(client, "SELECT count_if(a.id > 0) AS v FROM alpha.public.orders a JOIN beta.public.orders b ON a.id = b.id");

        dialectOnly.Status.ShouldBe(HttpStatusCode.Forbidden, dialectOnly.Body);
        var dialectBody = JsonNode.Parse(dialectOnly.Body)!;
        dialectBody["code"]!.GetValue<string>().ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
        dialectBody["reason"]!.GetValue<string>().ShouldBe("federated");

        unknown.Status.ShouldBe(HttpStatusCode.Forbidden, unknown.Body);
        var unknownBody = JsonNode.Parse(unknown.Body)!;
        unknownBody["code"]!.GetValue<string>().ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
        unknownBody["function"]!.GetValue<string>().ShouldBe("count_if");
        unknownBody["reason"].ShouldBeNull();
    }

    /// <summary>A function with a schema in its name is not the permitted function of that name.</summary>
    [Theory]
    [InlineData("public.lower(a.status)")]
    [InlineData("pg_catalog.lower(a.status)")]
    [InlineData("main.upper(lower(a.status))")]
    [InlineData("coalesce(pg_catalog.lower(a.status), 'none')")]
    public async Task FederatedStatement_RefusesAFunctionWithASchema(string expression)
    {
        await SeedAsync();

        var refused = await PostAsync(Client(), $"SELECT {expression} AS v FROM alpha.public.orders a JOIN beta.public.orders b ON a.id = b.id");

        refused.Status.ShouldBe(HttpStatusCode.Forbidden, refused.Body);
        JsonNode.Parse(refused.Body)!["code"]!.GetValue<string>().ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
    }

    [Fact]
    public async Task SingleSource_PostgreSqlFunction_Executes_AndIsListedForThatSource()
    {
        await SeedAsync();
        var client = Client();

        var run = await PostAsync(client, "SELECT date_trunc('day', created_at) AS d FROM alpha.public.orders");
        var listed = JsonNode.Parse(await client.GetStringAsync("/api/v1/sql/functions?sources=alpha"))!["functions"]!.AsArray();

        run.Status.ShouldBe(HttpStatusCode.OK, run.Body);
        listed.ShouldContain(f => f!["name"]!.GetValue<string>() == "date_trunc");
    }
}
