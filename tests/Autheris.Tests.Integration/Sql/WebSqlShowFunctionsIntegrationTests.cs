namespace Autheris.Tests.Integration.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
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
                ["Gateway:DataSources:Connections:beta:DefaultSchema"] = "public",
                ["Gateway:DataSources:Connections:beta:ConnectionString"] = ConnectionString,
                ["Gateway:WebSql:Enabled"] = "true",
                ["Gateway:WebSql:DefaultDataSourceName"] = "alpha",
                ["Gateway:WebSql:CrossSource:Enabled"] = "true",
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

    private HttpClient Client(string tenant = "tenant_alpha")
    {
        var client = _fixture.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-SHOWFN");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", tenant);
        return client;
    }

    private async Task RegisterAsync(string source, string table, bool active = true)
    {
        using var scope = _fixture.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<ITableMetadataRepository>();
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid(), DisplayName = table, TableName = table, SchemaName = "public", SourceName = source, SourceType = "PostgreSql", IsActive = active },
            Identifier = new TableIdentifier(source, "public", table),
            Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }, new TableColumn { ColumnName = "amount", DataType = "decimal" }],
            ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor(),
            ColumnMaskingRules = new Dictionary<string, MaskingRule>()
        });
    }

    private async Task SeedAsync()
    {
        await RegisterAsync("alpha", "orders");
        await RegisterAsync("beta", "orders");
        await RegisterAsync("dormant", "orders", active: false);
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
        var etag = (await client.GetAsync("/api/v1/sql/functions?sources=alpha")).Headers.ETag!.ToString();

        var bodies = new List<string>();
        foreach (var source in new[] { "nonexistent", "dormant", "other-tenant-source" })
        {
            var post = await PostAsync(client, $"SHOW FUNCTIONS FROM {source}");
            post.Status.ShouldBe(HttpStatusCode.Forbidden);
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

        dialectOnly.Status.ShouldBe(HttpStatusCode.Forbidden);
        var dialectBody = JsonNode.Parse(dialectOnly.Body)!;
        dialectBody["code"]!.GetValue<string>().ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
        dialectBody["reason"]!.GetValue<string>().ShouldBe("federated");

        unknown.Status.ShouldBe(HttpStatusCode.Forbidden);
        var unknownBody = JsonNode.Parse(unknown.Body)!;
        unknownBody["code"]!.GetValue<string>().ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
        unknownBody["function"]!.GetValue<string>().ShouldBe("count_if");
        unknownBody["reason"].ShouldBeNull();
    }

    [Fact]
    public async Task SingleSource_PostgreSqlFunction_Executes_AndIsListedForThatSource()
    {
        await SeedAsync();
        var client = Client();

        var run = await PostAsync(client, "SELECT date_trunc('day', created_at) AS d FROM alpha.public.orders");
        var listed = JsonNode.Parse(await client.GetStringAsync("/api/v1/sql/functions?sources=alpha"))!["functions"]!.AsArray();

        run.Status.ShouldBe(HttpStatusCode.OK);
        listed.ShouldContain(f => f!["name"]!.GetValue<string>() == "date_trunc");
    }
}
