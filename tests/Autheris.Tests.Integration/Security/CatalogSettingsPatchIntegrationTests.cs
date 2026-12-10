namespace Autheris.Tests.Integration.Security;

using Autheris.Tests.Integration.TestSupport;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>PATCH catalog-settings against a real governance store (PostgreSQL): one request persists tags, privacy and discovery and audits each category.</summary>
[Trait("Category", "Security")]
public sealed class CatalogSettingsPatchIntegrationTests : IClassFixture<CatalogSettingsPatchIntegrationTests.HostFixture>
{
    private const string Tenant = "tenant-a";
    private static readonly TableIdentifier Orders = new("dom_patch", "main", "orders");
    private readonly HostFixture _fixture;

    public CatalogSettingsPatchIntegrationTests(HostFixture fixture) => _fixture = fixture;

    private HttpClient CreateAdmin()
    {
        var client = _fixture.Factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-PATCH-ADMIN");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", Tenant);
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
            Columns = new List<TableColumn> { new() { ColumnName = "id", DataType = "integer" } }
        });
    }

    [Fact]
    public async Task CombinedPatch_PersistsAllCategories_AndAuditsEach()
    {
        await SeedAsync();
        using var admin = CreateAdmin();

        using var response = await admin.PatchWithETagAsync(
            $"/api/v1/catalog/datasets/{Orders}/catalog-settings",
            JsonContent.Create(new { tags = new[] { "pii" }, minGroupSize = "5", nonPersonal = true, hidden = true }));

        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        using var scope = _fixture.Factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var settings = await repo.GetDatasetCatalogSettingsAsync(Orders, strict: true, default);
        settings.ShouldNotBeNull();
        settings.Tags.ShouldContain(t => t.Tag == "pii");
        settings.MinGroupSize.ShouldBe(5);
        settings.NonPersonal.ShouldBe(true);
        settings.DiscoveryHidden.ShouldBeTrue();

        var entries = (await scope.ServiceProvider.GetRequiredService<IAuditLogRepository>().GetAuditLogEntriesAsync(1000)).ToArray();
        entries.ShouldContain(e => e.EventType == AuditEventTypes.CatalogTagsChanged);
        entries.ShouldContain(e => e.EventType == AuditEventTypes.CatalogMinGroupSizeChanged);
        entries.ShouldContain(e => e.EventType == AuditEventTypes.CatalogVisibilityChanged);
    }

    [Fact]
    public async Task DryRun_And_UnknownMember_WriteNothing()
    {
        await SeedAsync();
        using var admin = CreateAdmin();
        var before = await ReadAsync();

        using var dry = await admin.PatchWithETagAsync($"/api/v1/catalog/datasets/{Orders}/catalog-settings?dryRun=true", JsonContent.Create(new { tags = new[] { "dry" } }));
        using var unknown = await admin.PatchWithETagAsync($"/api/v1/catalog/datasets/{Orders}/catalog-settings", JsonContent.Create(new { bogus = 1 }));

        dry.StatusCode.ShouldBe(HttpStatusCode.OK);
        unknown.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await unknown.Content.ReadAsStringAsync()).ShouldNotContain("bogus");
        (await ReadAsync()).Tags.Select(t => t.Tag).ShouldBe(before.Tags.Select(t => t.Tag));
    }

    private async Task<DatasetCatalogSettings> ReadAsync()
    {
        using var scope = _fixture.Factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        return (await repo.GetDatasetCatalogSettingsAsync(Orders, strict: true, default))!;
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
                b.UseSetting("Gateway:Cluster:Secret", "integration-catalog-settings-patch-secret-0123456789abcdef");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("CatalogSettingsPatch"));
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
