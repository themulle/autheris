namespace Autheris.Tests.Integration;

using System.Net;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;

/// <summary>
/// Ingress at HTTP level (Docker-free): anonymous callers never reach protected endpoints, while the health probes stay reachable.
/// </summary>
[Trait("Category", "Security")]
public sealed class AnonymousIngressHttpTests : IClassFixture<AnonymousIngressHttpTests.Fixture>
{
    private readonly Fixture _fixture;

    public AnonymousIngressHttpTests(Fixture fixture) => _fixture = fixture;

    private static HttpRequestMessage Request(string method, string path, string? body)
    {
        var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (body is not null)
        {
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        }

        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        request.Headers.Add("GraphQL-Preflight", "1");
        return request;
    }

    [Theory]
    [InlineData("/api/v1/governance/audit")]
    [InlineData("/graphql")]
    [InlineData("/mcp")]
    [InlineData("/odata/v4/dom/sch/tbl")]
    [InlineData("/api/v1/sql")]
    public async Task DT_SC_09_Anonymous_Is_Unauthorized_On_Protected_Endpoints(string path)
    {
        using var client = _fixture.Host.CreateClient();

        var response = await client.SendAsync(Request("GET", path, null));

        // GraphQL and MCP answer GET with a transport-specific status; none of them may be a success.
        response.StatusCode.ShouldBeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden, HttpStatusCode.MethodNotAllowed, HttpStatusCode.NotAcceptable);
    }

    [Theory]
    [InlineData("/graphql", """{"query":"{ __typename }"}""")]
    [InlineData("/mcp", """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}""")]
    [InlineData("/api/v1/sql", """{"sql":"SELECT 1"}""")]
    public async Task DT_SC_09_Anonymous_Post_Is_Unauthorized(string path, string body)
    {
        using var client = _fixture.Host.CreateClient();

        var response = await client.SendAsync(Request("POST", path, body));

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Theory]
    [InlineData("/health/live")]
    [InlineData("/health/ready")]
    public async Task Health_Is_Reachable_Anonymously(string path)
    {
        using var client = _fixture.Host.CreateClient();

        var response = await client.GetAsync(path);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    public sealed class Fixture : IDisposable
    {
        private readonly IntegrationHost _host;

        public Fixture()
        {
            var settings = new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit"] = "1000",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("Fixture"),
                ["Gateway:Mcp:Enabled"] = "true",
                ["Gateway:Mcp:EndpointPath"] = "/mcp",
                ["Gateway:WebSql:Enabled"] = "true",
                ["Gateway:Modules:Enabled:0"] = "lakehouse",
                ["Gateway:Lakehouse:Enabled"] = "true",
            };
            LakehouseWorkspaceTestSettings.Apply((k, v) => settings[k] = v);
            _host = new IntegrationHost(settings);
        }

        public WebApplicationFactory<Program> Host => _host;

        public void Dispose()
        {
            _host.Dispose();
            Npgsql.NpgsqlConnection.ClearAllPools();
        }
    }
}
