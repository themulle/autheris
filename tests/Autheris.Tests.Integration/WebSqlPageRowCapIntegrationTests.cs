namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>A tier's <c>MaxResultRows</c> bounds a requested WebSQL page size: the page never delivers more rows than a plain read of that tier.</summary>
public sealed class WebSqlPageRowCapIntegrationTests : IClassFixture<WebSqlPageRowCapIntegrationTests.HostFixture>
{
    private const string Tenant = "tenant_cap";
    private const int Cap = 5;

    private readonly HostFixture _factory;

    public WebSqlPageRowCapIntegrationTests(HostFixture factory) => _factory = factory;

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        private readonly string _dbPath;

        public HostFixture()
        {
            _dbPath = PostgresDataSource.Create("cap", """
                CREATE TABLE cap_items (id INTEGER PRIMARY KEY, tenant_id TEXT);
                INSERT INTO cap_items SELECT g, 'tenant_cap' FROM generate_series(1, 40) g;
                """, "public");
        }

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:Insecure:danger_allow_anonymous_access"] = "true",
                ["Gateway:Insecure:danger_bypass_consent_checks"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("WebSqlPageRowCapIntegrationTests"),
                ["Gateway:DataSources:Connections:default:Provider"] = "PostgreSql",
                ["Gateway:DataSources:Connections:default:DefaultSchema"] = "public",
                ["Gateway:DataSources:Connections:default:ConnectionString"] = _dbPath,
                ["Gateway:WebSql:Enabled"] = "true",
                ["Gateway:WebSql:DefaultDataSourceName"] = "default",
                ["Gateway:WebSql:AllowDml"] = "false",
                ["Gateway:WebSql:MaxAllowedRows"] = "1000",
                ["Gateway:RateLimiting:ClientTiers:TierLimits:Standard:MaxResultRows"] = Cap.ToString(System.Globalization.CultureInfo.InvariantCulture),
            });
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            NpgsqlConnection.ClearAllPools();
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task TierMaxResultRows_PageSizeAbove_ReturnsAtMostCap()
    {
        using (var scope = _factory.Services.CreateScope())
        {
            var repo = scope.ServiceProvider.GetRequiredService<ITableMetadataRepository>();
            await repo.UpsertTableMetadataAsync(new TableMetadata
            {
                Table = new Table { Id = Guid.NewGuid(), DisplayName = "cap_items", TableName = "cap_items", SchemaName = "public", SourceName = "default", SourceType = "PostgreSql" },
                Identifier = new TableIdentifier("default", "public", "cap_items"),
                PrimaryKeyColumns = ["id"],
                ReplaceKeyDefinition = true,
                Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }, new TableColumn { ColumnName = "tenant_id", DataType = "varchar" }],
            });
        }

        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-CAP-1");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", Tenant);

        var response = await client.PostAsJsonAsync("/api/v1/sql", new { sql = "SELECT id FROM cap_items ORDER BY id", page = new { size = 50 } });
        var body = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("rows").GetArrayLength().ShouldBeLessThanOrEqualTo(Cap);
        doc.RootElement.GetProperty("page").GetProperty("size").GetInt32().ShouldBeLessThanOrEqualTo(Cap);
    }
}
