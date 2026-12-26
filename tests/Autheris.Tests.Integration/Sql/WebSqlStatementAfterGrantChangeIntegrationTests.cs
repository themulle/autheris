namespace Autheris.Tests.Integration.Sql;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// The rows of a finished statement are handed out only while the grants of its caller give the same access. The grants are created, changed and revoked
/// over the consent API of the running gateway, and the statement is polled right after the change.
/// </summary>
[Trait("Category", "Security")]
public sealed class WebSqlStatementAfterGrantChangeIntegrationTests(WebSqlStatementAfterGrantChangeIntegrationTests.HostFixture host)
    : IClassFixture<WebSqlStatementAfterGrantChangeIntegrationTests.HostFixture>
{
    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        private readonly string _source = PostgresDataSource.Create(
            "stmtgrants", "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, amount NUMERIC(10,2)); INSERT INTO orders VALUES (1,'a',10.00),(2,'b',20.00),(3,'c',30.00);");

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config) =>
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create(nameof(WebSqlStatementAfterGrantChangeIntegrationTests)),
                ["Gateway:DataSources:Connections:shop:Provider"] = "PostgreSql",
                ["Gateway:DataSources:Connections:shop:ConnectionString"] = _source,
                ["Gateway:DataSources:Connections:shop:DefaultSchema"] = PostgresDataSource.Schema,
                ["Gateway:DataSources:Allowlist:0"] = "shop",
                ["Gateway:WebSql:Enabled"] = "true",
                ["Gateway:WebSql:DefaultDataSourceName"] = "shop",
                ["Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit"] = "500",
            });

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            NpgsqlConnection.ClearAllPools();
        }
    }

    [Fact]
    public async Task Finished_statement_is_polled_after_a_grant_was_created_changed_and_revoked()
    {
        using var admin = Client("S-1-5-21-STMT-ADMIN", "GovernanceAdmin,GOVERNANCE_ADMIN");
        using var reader = Client("S-1-5-21-STMT-READER", "Consumer");
        await SendAsync(admin, HttpMethod.Put, "/api/v1/catalog/datasets/shop.main.orders/definition", new
        {
            schemaVersion = 1,
            dataSource = "shop",
            kind = "table",
            columns = new[] { new { name = "id", nativeType = "integer" }, new { name = "customer", nativeType = "text" }, new { name = "amount", nativeType = "numeric(10,2)" } },
            primaryKey = new[] { "id" }
        });
        var domain = await SendAsync(admin, HttpMethod.Post, "/api/v1/governance/domains", new { name = "shop", visibility = "Open" });
        await SendAsync(admin, HttpMethod.Put, $"/api/v1/governance/domains/{domain.GetProperty("id").GetGuid():D}/tables", new { datasetIds = new[] { "shop.main.orders" } });

        var first = await GrantAsync(admin, reader, "id", "customer");
        var narrow = await RunAsync(reader, "SELECT id, customer FROM shop.main.orders ORDER BY id");
        (await PollAsync(reader, narrow)).ShouldBe("FINISHED:3");
        (await PollAsync(reader, narrow)).ShouldBe("FINISHED:3", "nothing changed");

        // Another grant was created: the caller has other rights than the ones the result was made with.
        var second = await GrantAsync(admin, reader, "amount");
        (await PollAsync(reader, narrow)).ShouldBe("FAILED:0");
        var wide = await RunAsync(reader, "SELECT id, amount FROM shop.main.orders ORDER BY id");
        (await PollAsync(reader, wide)).ShouldBe("FINISHED:3");

        // The rights became narrower.
        await RevokeAsync(admin, second);
        (await PollAsync(reader, wide)).ShouldBe("FAILED:0");
        var last = await RunAsync(reader, "SELECT id, customer FROM shop.main.orders ORDER BY id");
        (await PollAsync(reader, last)).ShouldBe("FINISHED:3");

        // The grant was changed to a later end: the access is the same, so the rows stay available.
        var renewed = await SendAsync(
            admin, HttpMethod.Post, $"/api/v1/consents/grants/{first:D}/renew", new { validTo = DateTimeOffset.UtcNow.AddDays(14), justification = "The report is still needed" });
        (await PollAsync(reader, last)).ShouldBe("FINISHED:3");

        // The last grant ended.
        await RevokeAsync(admin, renewed.GetProperty("grantId").GetGuid());
        (await PollAsync(reader, last)).ShouldBe("FAILED:0");
    }

    private HttpClient Client(string sid, string roles)
    {
        var client = host.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", sid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
        return client;
    }

    private static async Task<JsonElement> SendAsync(HttpClient client, HttpMethod method, string route, object? body = null)
    {
        using var request = new HttpRequestMessage(method, route) { Content = body is null ? null : JsonContent.Create(body) };
        if (method == HttpMethod.Post && !route.StartsWith("/api/v1/sql", StringComparison.Ordinal))
        {
            request.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("N"));
        }

        using var response = await client.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        ((int)response.StatusCode).ShouldBeInRange(200, 299, $"{method} {route}: {text}");
        return JsonDocument.Parse(text).RootElement;
    }

    private static async Task<Guid> GrantAsync(HttpClient admin, HttpClient reader, params string[] columns)
    {
        var requested = await SendAsync(reader, HttpMethod.Post, "/api/v1/consents/requests", new
        {
            kind = "data",
            justification = "Reads the orders of the shop",
            durationDays = 7,
            target = new { objectId = "shop.main.orders", columns }
        });
        var decided = await SendAsync(
            admin, HttpMethod.Post, $"/api/v1/consents/requests/{requested.GetProperty("id").GetGuid():D}/decision",
            new { action = "APPROVE", expectedVersion = requested.GetProperty("version").GetInt32() });
        return decided.GetProperty("grants").EnumerateArray().ShouldHaveSingleItem().GetProperty("id").GetGuid();
    }

    private static Task RevokeAsync(HttpClient admin, Guid grant) =>
        SendAsync(admin, HttpMethod.Post, $"/api/v1/consents/grants/{grant:D}/revoke", new { reason = "access no longer needed" });

    private static async Task<string> RunAsync(HttpClient reader, string sql)
    {
        var submitted = await SendAsync(reader, HttpMethod.Post, "/api/v1/sql?wait_timeout=20s", new { sql });
        submitted.GetProperty("state").GetString().ShouldBe("FINISHED", submitted.ToString());
        return submitted.GetProperty("id").GetString()!;
    }

    /// <summary>The state of the statement and the number of rows in the answer.</summary>
    private static async Task<string> PollAsync(HttpClient reader, string statement)
    {
        using var response = await reader.GetAsync($"/api/v1/sql/statements/{statement}");
        var text = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, text);
        using var body = JsonDocument.Parse(text);
        var rows = body.RootElement.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array ? data.GetArrayLength() : 0;
        return $"{body.RootElement.GetProperty("state").GetString()}:{rows}";
    }
}
