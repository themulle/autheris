namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;

public class DbtIntegrationTests : IClassFixture<DbtIntegrationTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    private const string SampleDbtManifest = """
    {
      "nodes": {
        "model.analytics.monthly_revenue": {
          "name": "monthly_revenue",
          "database": "default",
          "schema": "default",
          "description": "Monthly revenue model",
          "config": { "materialized": "table" },
          "contract": { "enforced": true },
          "tags": ["finance", "reporting"],
          "meta": { "owner": "FinanceTeam" },
          "columns": {
            "account_id": {
              "name": "account_id",
              "data_type": "integer",
              "description": "Account identifier",
              "tags": [],
              "meta": {}
            },
            "contact_email": {
              "name": "contact_email",
              "data_type": "varchar",
              "description": "Finance contact email",
              "tags": ["pii"],
              "meta": { "pii": "true" }
            }
          },
          "depends_on": { "nodes": [] }
        }
      }
    }
    """;

    public DbtIntegrationTests(HostFixture factory)
    {
        _factory = factory;
    }

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Development");
            DbtWorkspaceTestSettings.Apply((k, v) => builder.UseSetting(k, v));
            base.ConfigureWebHost(builder);
        }

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("DbtIntegrationTests"),
            });
        }
    }

    [Fact]
    public async Task DbtSyncEndpoint_RequiresAuthentication()
    {
        var client = _factory.CreateClient();
        var content = new StringContent(SampleDbtManifest, Encoding.UTF8, "application/json");

        var response = await client.PostAsync("/api/v1/integrations/dbt/sync", content);
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task DbtSyncEndpoint_WithAuthenticatedUser_IngestsManifestSuccessfully()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");

        // The catalog is shared by the tests of this class: a model of its own keeps its PII proposal from being "already pending".
        var ownManifest = SampleDbtManifest.Replace("monthly_revenue", "monthly_revenue_ingest", StringComparison.Ordinal);
        var content = new StringContent(ownManifest, Encoding.UTF8, "application/json");
        var response = await client.PostAsync("/api/v1/integrations/dbt/sync", content);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var body = await response.Content.ReadAsStringAsync();
        body.ShouldContain("\"success\":true");
        body.ShouldContain("\"parsedModelsCount\":1");
        body.ShouldContain("\"generatedProposalsCount\":1");
    }

    [Fact]
    public async Task DbtExposuresEndpoint_ReturnsValidYamlExposures()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-USER-1");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GatewayAdmin");

        var response = await client.GetAsync("/api/v1/integrations/dbt/exposures");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var yaml = await response.Content.ReadAsStringAsync();
        yaml.ShouldContain("version: 2");
        yaml.ShouldContain("exposures:");

    }

    [Theory]
    [InlineData("/api/v1/integrations/dbt/sync")]
    [InlineData("/api/v1/integrations/dbt/run-results")]
    [InlineData("/api/v1/integrations/dbt/health/reset")]
    public async Task DbtGlobalMutationEndpoints_NonAdminRole_ReturnsForbidden(string path)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-OWNER-1");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Consumer");

        var response = await client.PostAsync(path, new StringContent("{}", Encoding.UTF8, "application/json"));

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Theory]
    [InlineData("/api/v1/integrations/dbt/exposures")]
    [InlineData("/api/v1/integrations/dbt/proposals")]
    [InlineData("/api/v1/integrations/dbt/health")]
    public async Task DbtGlobalReadEndpoints_NonAdminRole_ReturnsForbidden(string path)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-OWNER-1");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Consumer");

        var response = await client.GetAsync(path);

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task DbtExposuresEndpoint_NonPrivilegedUser_ReturnsForbidden()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-USER-1");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Viewer");

        var response = await client.GetAsync("/api/v1/integrations/dbt/exposures");
        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task DbtProposalsAndApproval_Workflow_Succeeds()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GatewayAdmin");

        // 1. Sync manifest to generate proposal
        var content = new StringContent(SampleDbtManifest, Encoding.UTF8, "application/json");
        var syncResponse = await client.PostAsync("/api/v1/integrations/dbt/sync", content);
        syncResponse.StatusCode.ShouldBe(HttpStatusCode.OK);

        // 2. Fetch pending proposals
        var proposalsResponse = await client.GetAsync("/api/v1/integrations/dbt/proposals");
        proposalsResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
        var proposalsJson = await proposalsResponse.Content.ReadAsStringAsync();
        proposalsJson.ShouldContain("contact_email");
        proposalsJson.ShouldContain("MASK_EMAIL");

        using var doc = System.Text.Json.JsonDocument.Parse(proposalsJson);
        var firstProposal = doc.RootElement.GetProperty("items").EnumerateArray().First();
        var proposalId = firstProposal.GetProperty("id").GetString();

        // 3. R-EXT-1: approving a proposal for a table that is not in the catalog has no effect -> 409, still pending
        var conflictResponse = await client.PostAsJsonAsync($"/api/v1/integrations/dbt/proposals/{proposalId}/decision", new { action = "APPROVE" });
        conflictResponse.StatusCode.ShouldBe(HttpStatusCode.Conflict);

        // 4. Register the table, then the approval applies the masking rule
        var tableJson = firstProposal.GetProperty("table");
        var tableId = new Autheris.Domain.Common.TableIdentifier(
            tableJson.GetProperty("domain").GetString()!,
            tableJson.GetProperty("schema").GetString()!,
            tableJson.GetProperty("tableName").GetString()!);
        using (var scope = _factory.Services.CreateScope())
        {
            var repo = scope.ServiceProvider.GetRequiredService<Autheris.Application.Common.Interfaces.ITableMetadataRepository>();
            await repo.UpsertTableMetadataAsync(new Autheris.Domain.Model.TableMetadata
            {
                Identifier = tableId,
                Table = new Autheris.Domain.Model.Table { SourceName = tableId.Domain, SchemaName = tableId.Schema, TableName = tableId.TableName, SourceType = "PostgreSQL" },
                Columns =
                [
                    new Autheris.Domain.Model.TableColumn { ColumnName = "account_id", DataType = "integer" },
                    new Autheris.Domain.Model.TableColumn { ColumnName = "contact_email", DataType = "varchar" }
                ]
            });
        }

        var approveResponse = await client.PostAsJsonAsync($"/api/v1/integrations/dbt/proposals/{proposalId}/decision", new { action = "APPROVE" });
        approveResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
        var approveBody = await approveResponse.Content.ReadAsStringAsync();
        approveBody.ShouldContain("\"status\":\"APPROVED\""); // DbtProposalStatus.Approved (UPPER_SNAKE wire name)
    }

    [Fact]
    public async Task DbtValidateContractEndpoint_WithValidContract_ReturnsOk()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");

        var content = new StringContent(SampleDbtManifest, Encoding.UTF8, "application/json");
        var response = await client.PostAsync("/api/v1/integrations/dbt/sync?dryRun=true", content);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var body = await response.Content.ReadAsStringAsync();
        body.ShouldContain("\"contractValidation\"");
        body.ShouldContain("\"isCompatible\":true");
        body.ShouldContain("\"validatedModelsCount\":1");
    }

    [Fact]
    public async Task DbtRunResultsAndHealthWorkflow_Succeeds()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GatewayAdmin");

        var sampleRunResults = """
        {
          "metadata": {
            "dbt_version": "1.8.0",
            "generated_at": "2026-09-29T05:00:00Z",
            "elapsed_time": 1.5
          },
          "results": [
            {
              "status": "fail",
              "execution_time": 0.5,
              "unique_id": "test.analytics.not_null_revenue_health_account_id.xyz",
              "failures": 5,
              "message": "Got 5 nulls"
            }
          ]
        }
        """;

        // 0. Sync manifest so that models and test target mappings are registered
        const string healthManifest = """{"nodes":{"model.analytics.revenue_health":{"name":"revenue_health","database":"default","schema":"default","config":{"materialized":"table"},"columns":{}}}}""";
        var syncContent = new StringContent(healthManifest, Encoding.UTF8, "application/json");
        var syncResponse = await client.PostAsync("/api/v1/integrations/dbt/sync", syncContent);
        syncResponse.StatusCode.ShouldBe(HttpStatusCode.OK);

        await AddToCatalogAsync("revenue_health");

        // 1. Post run_results.json
        var content = new StringContent(sampleRunResults, Encoding.UTF8, "application/json");
        var postResponse = await client.PostAsync("/api/v1/integrations/dbt/run-results", content);
        postResponse.StatusCode.ShouldBe(HttpStatusCode.OK);

        // 2. Query health for the model
        var healthResponse = await client.GetAsync("/api/v1/integrations/dbt/health?table=revenue_health");
        healthResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
        var healthBody = await healthResponse.Content.ReadAsStringAsync();
        healthBody.ShouldContain("\"status\":\"QUARANTINED\""); // UPPER_SNAKE wire name

        // 3. Reset health
        var resetResponse = await client.PostAsync("/api/v1/integrations/dbt/health/reset?table=revenue_health", null);
        resetResponse.StatusCode.ShouldBe(HttpStatusCode.NoContent);

        // 4. Verify healthy again
        var recheckResponse = await client.GetAsync("/api/v1/integrations/dbt/health?table=revenue_health");
        recheckResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
        var recheckBody = await recheckResponse.Content.ReadAsStringAsync();
        recheckBody.ShouldContain("\"status\":\"HEALTHY\""); // UPPER_SNAKE wire name
    }

    /// <summary>The table of a synchronised model: health is stored with the catalog entry, and only a table of the catalog can be read.</summary>
    private Task AddToCatalogAsync(string table)
    {
        var id = new Autheris.Domain.Common.TableIdentifier("default", "default", table);
        return _factory.Services.GetRequiredService<Autheris.Application.Common.Interfaces.ITableMetadataRepository>().UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = id,
            Table = new Table { Id = Guid.NewGuid(), SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
            Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }]
        });
    }

    [Fact]
    public async Task GraphQLQuery_QuarantinedTable_BlocksWithTableInQuarantineError()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN-SID");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GatewayAdmin");
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");

        // 0. Sync manifest so that models and test target mappings are registered
        var sampleManifest = """
        {
          "nodes": {
            "model.analytics.finance_table_1": {
              "name": "finance_table_1",
              "database": "default",
              "schema": "default",
              "description": "Finance table",
              "config": { "materialized": "table" },
              "columns": {}
            }
          }
        }
        """;
        var syncResponse = await client.PostAsync("/api/v1/integrations/dbt/sync", new StringContent(sampleManifest, Encoding.UTF8, "application/json"));
        syncResponse.StatusCode.ShouldBe(HttpStatusCode.OK);

        await AddToCatalogAsync("finance_table_1");

        // 1. Post failing run_results for finance_table_1
        var sampleRunResults = """
        {
          "metadata": { "dbt_version": "1.8.0", "generated_at": "2026-09-29T05:00:00Z" },
          "results": [
            {
              "status": "fail",
              "unique_id": "test.analytics.not_null_finance_table_1_id.xyz",
              "failures": 10,
              "message": "Found 10 nulls in finance_table_1"
            }
          ]
        }
        """;

        var content = new StringContent(sampleRunResults, Encoding.UTF8, "application/json");
        var postResponse = await client.PostAsync("/api/v1/integrations/dbt/run-results", content);
        postResponse.StatusCode.ShouldBe(HttpStatusCode.OK);

        // 2. Query quarantined table via GraphQL
        var query = new
        {
            query = @"query { table(domain: ""finance"", name: ""finance_table_1"") { tableName totalCount } }"
        };
        var gqlResponse = await client.PostAsJsonAsync("/graphql", query);
        gqlResponse.StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        var body = await gqlResponse.Content.ReadAsStringAsync();
        body.ShouldContain("TABLE_IN_QUARANTINE");
        body.ShouldContain("Quarantined");

        // 3. Reset health
        var resetResponse = await client.PostAsync("/api/v1/integrations/dbt/health/reset?table=finance_table_1", null);
        resetResponse.StatusCode.ShouldBe(HttpStatusCode.NoContent);

        // 4. Query again - should no longer be blocked by TABLE_IN_QUARANTINE
        var recheckResponse = await client.PostAsJsonAsync("/graphql", query);
        var recheckBody = await recheckResponse.Content.ReadAsStringAsync();
        recheckBody.ShouldNotContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    public async Task DbtRunResults_UnprivilegedUser_ReturnsForbidden()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-NORMAL-USER");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Viewer");

        var sampleRunResults = """
        {
          "metadata": { "dbt_version": "1.8.0", "generated_at": "2026-09-29T05:00:00Z" },
          "results": []
        }
        """;

        var content = new StringContent(sampleRunResults, Encoding.UTF8, "application/json");
        var postResponse = await client.PostAsync("/api/v1/integrations/dbt/run-results", content);
        postResponse.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }
}

