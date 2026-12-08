namespace Autheris.Tests.Integration.Governance;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>Column classification addressed by <c>domain.schema.table.column</c> against a real governance store (PostgreSQL).</summary>
[Trait("Category", "Security")]
public sealed class ColumnAddressTenantIsolationIntegrationTests : IClassFixture<ColumnAddressTenantIsolationIntegrationTests.HostFixture>
{
    private const string Tenant = "tenant-a";
    private static readonly TableIdentifier Orders = new("dom_column", "main", "orders");
    private readonly HostFixture _fixture;

    public ColumnAddressTenantIsolationIntegrationTests(HostFixture fixture) => _fixture = fixture;

    private HttpClient CreateClient(string tenant, string role)
    {
        var client = _fixture.Factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-COLUMN-" + tenant);
        client.DefaultRequestHeaders.Add("X-Test-Roles", role);
        client.DefaultRequestHeaders.Add("X-Test-Tenant", tenant);
        return client;
    }

    private async Task SeedAsync()
    {
        using var scope = _fixture.Factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid(), DisplayName = "orders", TableName = Orders.TableName, SchemaName = Orders.Schema, SourceType = "PostgreSql", SourceName = Orders.Domain },
            Identifier = Orders,
            Columns = new List<TableColumn> { new() { ColumnName = "email", DataType = "varchar" } }
        });
    }

    private static async Task<(HttpStatusCode Status, string Body)> PatchAsync(HttpClient client, string address)
    {
        using var response = await client.PatchAsync($"/api/v1/catalog/columns/{address}/classification", JsonContent.Create(new { codes = new { add = new[] { "PII" } } }));
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    // The request identity (trace ids and the echoed request path, which differs by the column asked for) is not part of the comparison.
    private static string NormalizeIds(string body) =>
        System.Text.RegularExpressions.Regex.Replace(body, "\"(traceId|correlationId|instance)\"\\s*:\\s*\"[^\"]*\"", "\"$1\":\"-\"");

    [Fact]
    public async Task Patch_CallerWithoutClassifyAuthority_Returns404()
    {
        await SeedAsync();
        using var other = CreateClient("tenant-b", "Consumer");
        using var unknownCaller = CreateClient("tenant-b", "Consumer");

        var denied = await PatchAsync(other, $"{Orders}.email");
        var unknown = await PatchAsync(unknownCaller, $"{Orders}.nope");

        denied.Status.ShouldBe(HttpStatusCode.NotFound, denied.Body);
        unknown.Status.ShouldBe(HttpStatusCode.NotFound);
        denied.Body.ShouldContain("CLASSIFICATION_COLUMN_NOT_FOUND");
        NormalizeIds(denied.Body).ShouldBe(NormalizeIds(unknown.Body));
    }

    [Fact]
    public async Task Patch_GuidColumnId_Returns400()
    {
        using var admin = CreateClient(Tenant, "GovernanceAdmin");

        var result = await PatchAsync(admin, Guid.NewGuid().ToString("D"));

        result.Status.ShouldBe(HttpStatusCode.BadRequest, result.Body);
    }

    public sealed class HostFixture : IDisposable
    {
        public WebApplicationFactory<Program> Root { get; } = new();
        public WebApplicationFactory<Program> Factory { get; }

        public HostFixture()
        {
            Factory = Root.WithWebHostBuilder(b =>
            {
                b.UseSetting("Gateway:Tenancy:DefaultTenantId", Tenant);
                b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                b.UseSetting("Gateway:Cluster:Secret", "integration-column-address-secret-0123456789abcdef");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("ColumnAddress"));
            });
        }

        public void Dispose()
        {
            Factory.Dispose();
            Root.Dispose();
            Npgsql.NpgsqlConnection.ClearAllPools();
        }
    }
}
