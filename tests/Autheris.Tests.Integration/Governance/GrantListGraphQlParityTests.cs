namespace Autheris.Tests.Integration.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// The own-grants view of the REST grant list (<c>mine=true</c>) and the GraphQL <c>myActiveConsents</c> field show the same grants
/// with the same base fields for the same caller.
/// </summary>
[Trait("Category", "Security")]
public sealed class GrantListGraphQlParityTests : IClassFixture<GrantListGraphQlParityTests.HostFixture>
{
    private const string Tenant = "tenant-parity";
    private const string Caller = "S-1-5-21-PARITY-ALICE";
    private const string Other = "S-1-5-21-PARITY-BOB";
    private static readonly TableIdentifier Orders = new("dom_p", "main", "orders_p");

    private readonly HostFixture _fixture;

    public GrantListGraphQlParityTests(HostFixture fixture) => _fixture = fixture;

    public sealed class HostFixture : IDisposable
    {
        private readonly WebApplicationFactory<Program> _root = new();

        public HostFixture()
        {
            Factory = _root.WithWebHostBuilder(b =>
            {
                b.UseEnvironment("Development");
                b.UseSetting("Gateway:DataSources:Allowlist:0", "dom_p");
                b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "1000");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("GrantListGraphQlParityTests"));
                b.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?> { ["Gateway:Tenancy:DefaultTenantId"] = null }));
            });
        }

        public WebApplicationFactory<Program> Factory { get; }

        public bool Seeded { get; set; }

        public void Dispose()
        {
            Factory.Dispose();
            _root.Dispose();
            Npgsql.NpgsqlConnection.ClearAllPools();
        }
    }

    private async Task SeedAsync()
    {
        if (_fixture.Seeded)
        {
            return;
        }

        using var scope = _fixture.Factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid(), DisplayName = Orders.TableName, TableName = Orders.TableName, SchemaName = Orders.Schema, SourceType = "PostgreSql", SourceName = Orders.Domain },
            Identifier = Orders,
            OwnerTenantId = Tenant,
            Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }]
        });
        var meta = await repo.GetTableMetadataAsync(Orders);
        foreach (var sid in new[] { Caller, Caller, Caller, Other })
        {
            await repo.CreateConsentAsync(new Consent
            {
                TableId = meta!.Table.Id,
                TableIdentifier = Orders,
                TenantId = new TenantId(Tenant),
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(sid),
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(1),
                ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
            });
        }

        _fixture.Seeded = true;
    }

    private HttpClient Client()
    {
        var client = _fixture.Factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", Caller);
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", Tenant);
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        return client;
    }

    private const string Fields = "id tableIdentifier effect granteeType granteeSid validFrom validTo effectiveValidTo isActive grantKind targetColumns description";

    private static async Task<JsonDocument> GraphAsync(HttpClient client, string arguments, string selection = "items { " + Fields + " } nextCursor groupsTruncated")
    {
        var query = "{ myActiveConsents" + arguments + " { " + selection + " } }";
        using var content = new StringContent(JsonSerializer.Serialize(new { query }), Encoding.UTF8, "application/json");
        using var response = await client.PostAsync(new Uri("/graphql", UriKind.Relative), content);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync());
    }

    private static async Task<(HttpStatusCode Status, JsonDocument Body)> RestAsync(HttpClient client, string query)
    {
        using var response = await client.GetAsync("/api/v1/grants?mine=true&state=ACTIVE" + query);
        return (response.StatusCode, JsonDocument.Parse(await response.Content.ReadAsStringAsync()));
    }

    private static string? ErrorCode(JsonDocument graph) =>
        graph.RootElement.GetProperty("errors")[0].GetProperty("extensions").GetProperty("code").GetString();

    [Fact]
    public async Task Rest_mine_and_graphql_myActiveConsents_return_the_same_base_fields()
    {
        await SeedAsync();
        using var client = Client();

        var (restStatus, rest) = await RestAsync(client, "&limit=1&objectId=" + Orders);
        restStatus.ShouldBe(HttpStatusCode.OK);
        var restItems = rest.RootElement.GetProperty("items").EnumerateArray().ToList();

        using var graph = await GraphAsync(client, "(table: \"dom_p.main.orders_p\", first: 1)");
        var graphItems = graph.RootElement.GetProperty("data").GetProperty("myActiveConsents").GetProperty("items").EnumerateArray().ToList();

        restItems.Count.ShouldBe(1);
        graphItems.Count.ShouldBe(1);
        var r = restItems[0];
        var g = graphItems[0];
        g.GetProperty("id").GetGuid().ShouldBe(r.GetProperty("id").GetGuid());
        g.GetProperty("tableIdentifier").GetString().ShouldBe(r.GetProperty("objectId").GetString());
        g.GetProperty("effect").GetString().ShouldBe(r.GetProperty("effect").GetString(), StringCompareShould.IgnoreCase);
        g.GetProperty("granteeSid").GetString().ShouldBe(r.GetProperty("granteeRef").GetProperty("id").GetString());
        g.GetProperty("grantKind").GetString().ShouldBe(r.GetProperty("grantKind").GetString());
        g.GetProperty("isActive").GetBoolean().ShouldBe(r.GetProperty("isActive").GetBoolean());
        g.GetProperty("validFrom").GetDateTimeOffset().ShouldBe(r.GetProperty("validFrom").GetDateTimeOffset());
        g.GetProperty("validTo").GetDateTimeOffset().ShouldBe(r.GetProperty("validTo").GetDateTimeOffset());
        g.GetProperty("effectiveValidTo").GetDateTimeOffset().ShouldBe(r.GetProperty("effectiveValidTo").GetDateTimeOffset());
        g.GetProperty("targetColumns").ValueKind.ShouldBe(r.GetProperty("targetColumns").ValueKind);

        // Neither channel carries the grant of another principal.
        graph.RootElement.GetRawText().ShouldNotContain(Other);
        rest.RootElement.GetRawText().ShouldNotContain(Other);
        rest.Dispose();
    }

    [Fact]
    public async Task Rest_and_graphql_pages_match_across_two_pages()
    {
        await SeedAsync();
        using var client = Client();

        var restIds = new List<Guid>();
        var graphIds = new List<Guid>();
        string? restCursor = null;
        string? graphCursor = null;
        bool? restTruncated = null;
        bool? graphTruncated = null;
        for (var page = 0; page < 2; page++)
        {
            var (status, rest) = await RestAsync(client, "&limit=1" + (restCursor is null ? string.Empty : "&cursor=" + Uri.EscapeDataString(restCursor)));
            status.ShouldBe(HttpStatusCode.OK);
            restIds.AddRange(rest.RootElement.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("id").GetGuid()));
            restCursor = rest.RootElement.GetProperty("nextCursor").GetString();
            restTruncated = rest.RootElement.TryGetProperty("groupsTruncated", out var rt) ? rt.GetBoolean() : null;
            rest.Dispose();

            using var graph = await GraphAsync(client, "(first: 1" + (graphCursor is null ? string.Empty : ", after: \"" + graphCursor + "\"") + ")");
            var data = graph.RootElement.GetProperty("data").GetProperty("myActiveConsents");
            graphIds.AddRange(data.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("id").GetGuid()));
            graphCursor = data.GetProperty("nextCursor").GetString();
            graphTruncated = data.GetProperty("groupsTruncated").GetBoolean();
        }

        restIds.Count.ShouldBe(2);
        restIds.Distinct().Count().ShouldBe(2);
        graphIds.ShouldBe(restIds);
        graphTruncated.ShouldBe(restTruncated ?? false);
        restCursor.ShouldNotBeNullOrWhiteSpace();
        graphCursor.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task Cross_channel_cursors_are_rejected()
    {
        await SeedAsync();
        using var client = Client();

        var (_, rest) = await RestAsync(client, "&limit=1");
        var restCursor = rest.RootElement.GetProperty("nextCursor").GetString();
        rest.Dispose();
        using var graph = await GraphAsync(client, "(first: 1)");
        var graphCursor = graph.RootElement.GetProperty("data").GetProperty("myActiveConsents").GetProperty("nextCursor").GetString();
        restCursor.ShouldNotBeNullOrWhiteSpace();
        graphCursor.ShouldNotBeNullOrWhiteSpace();

        using var restToGraph = await GraphAsync(client, "(first: 1, after: \"" + restCursor + "\")", "nextCursor");
        ErrorCode(restToGraph).ShouldBe("INVALID_CURSOR");

        var (status, body) = await RestAsync(client, "&limit=1&cursor=" + Uri.EscapeDataString(graphCursor!));
        status.ShouldBe(HttpStatusCode.BadRequest);
        body.RootElement.GetRawText().ShouldContain("INVALID_CURSOR");
        body.Dispose();
    }

    [Fact]
    public async Task Invisible_table_matches_rest_status_semantics()
    {
        await SeedAsync();
        using var client = Client();
        const string missing = "dom_p.main.not_there";

        var (status, rest) = await RestAsync(client, "&objectId=" + missing);
        rest.Dispose();
        using var graph = await GraphAsync(client, "(first: 1, table: \"" + missing + "\")", "items { id }");

        status.ShouldBe(HttpStatusCode.NotFound);
        ErrorCode(graph).ShouldBe("NOT_FOUND");
        graph.RootElement.GetRawText().ShouldNotContain(missing);
    }
}
