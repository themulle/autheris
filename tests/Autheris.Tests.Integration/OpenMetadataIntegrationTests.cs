using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Autheris.Application.Catalog.OpenMetadata;
using Autheris.Modules.OpenMetadata;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Autheris.Tests.Integration.Modules;

namespace Autheris.Tests.Integration;

public class OpenMetadataIntegrationTests : IClassFixture<OpenMetadataIntegrationTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;
    private readonly IOpenMetadataClient _mockOmClient;

    public OpenMetadataIntegrationTests(HostFixture fixture)
    {
        _factory = fixture;
        _mockOmClient = fixture.MockOmClient;
    }

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        public IOpenMetadataClient MockOmClient { get; } = Substitute.For<IOpenMetadataClient>();

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            var settings = new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("OpenMetadataIntegrationTests"),
                ["Gateway:OpenMetadata:WebhookSecret"] = "test-webhook-secret-999",
            };
            OpenMetadataWorkspaceTestSettings.Apply((k, v) => settings[k] = v);
            config.AddInMemoryCollection(settings);
        }

        protected override void ConfigureHostServices(IServiceCollection services)
        {
            services.ReplaceModuleService<IOpenMetadataClient>(MockOmClient);
        }
    }

    [Fact]
    public async Task Webhook_WithoutSignature_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        var content = new StringContent("{\"eventType\":\"entityCreated\",\"entityType\":\"table\"}", Encoding.UTF8, "application/json");

        var response = await client.PostAsync("/api/v1/webhooks/openmetadata", content);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Webhook_WithValidSignature_ReturnsOk()
    {
        var client = _factory.CreateClient();
        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var eventId = Guid.NewGuid();
        var payload = $"{{\"id\":\"{eventId}\",\"timestamp\":{nowMs},\"eventType\":\"entityUpdated\",\"entityType\":\"table\",\"entityFullyQualifiedName\":\"service.db.schema.customers\"}}";

        var hash = HMACSHA256.HashData(Encoding.UTF8.GetBytes("test-webhook-secret-999"), Encoding.UTF8.GetBytes(payload));
        var hex = Convert.ToHexStringLower(hash);

        var table = new OpenMetadataTable
        {
            Id = Guid.NewGuid(),
            Name = "customers",
            FullyQualifiedName = "service.db.schema.customers"
        };

        _mockOmClient.GetTableByFqnAsync("service.db.schema.customers", Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<OpenMetadataTable?>(table));

        var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/webhooks/openmetadata")
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json")
        };
        request.Headers.Add("X-OpenMetadata-Signature", $"sha256={hex}");

        var response = await client.SendAsync(request);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task GraphQL_SyncOpenMetadataMutation_ForbiddenForNonAdmin()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-NON-ADMIN");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "StandardUser");

        var mutation = new
        {
            query = "mutation { syncOpenMetadata(dryRun: true) { success syncedTables } }"
        };

        var response = await client.PostAsync("/graphql", new StringContent(JsonSerializer.Serialize(mutation), Encoding.UTF8, "application/json"));
        var body = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        body.ShouldContain("FORBIDDEN");
    }

    [Fact]
    public async Task GraphQL_SyncOpenMetadataMutation_AllowedForGovernanceAdmin()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");

        _mockOmClient.GetTablesAsync(Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<OpenMetadataTable>>([]));
        _mockOmClient.GetPoliciesAsync(Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<OpenMetadataPolicy>>([]));
        _mockOmClient.GetRolesAsync(Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<OpenMetadataRole>>([]));
        _mockOmClient.GetTeamsAsync(Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<OpenMetadataTeam>>([]));
        _mockOmClient.GetUsersAsync(Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<OpenMetadataUser>>([]));

        var mutation = new
        {
            query = "mutation { syncOpenMetadata(dryRun: true) { success syncedTables } }"
        };

        var response = await client.PostAsync("/graphql", new StringContent(JsonSerializer.Serialize(mutation), Encoding.UTF8, "application/json"));
        var body = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        body.ShouldContain("\"success\":true");
    }
}
