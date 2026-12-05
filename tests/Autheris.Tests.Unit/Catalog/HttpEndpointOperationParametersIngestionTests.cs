namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Sync;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class HttpEndpointOperationParametersIngestionTests
{
    private const string CommitSha = "0123456789abcdef";

    [Fact]
    public async Task IngestOpenApiJson_ExtractsPathItemAndOperationParameters_WithRefsOverridesAndReservedFiltering()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Jobs API", "version": "1.0.0" },
          "paths": {
            "/orgs/{orgId}/jobs/{jobId}/tasks": {
              "parameters": [
                { "$ref": "#/components/parameters/OrgIdPath" },
                { "name": "status", "in": "query", "required": false, "description": "PathItem description", "schema": { "type": "string" } },
                { "name": "tenant_id", "in": "query", "required": true, "schema": { "type": "string" } }
              ],
              "get": {
                "summary": "List tasks of a job",
                "x-autheris-pagination": { "strategy": "page", "pageParamName": "pageNum", "sizeParamName": "perPage" },
                "parameters": [
                  { "name": "jobId", "in": "path", "required": true, "description": "Job identifier", "schema": { "type": "string", "format": "uuid" } },
                  { "name": "status", "in": "query", "required": true, "description": "Task status filter", "schema": { "$ref": "#/components/schemas/TaskStatus" } },
                  { "name": "priority", "in": "query", "required": false, "schema": { "type": ["integer", "null"], "format": "int64" } },
                  { "name": "role", "in": "query", "required": false, "schema": { "type": "string" } },
                  { "name": "isAdmin", "in": "query", "required": false, "schema": { "type": "boolean" } },
                  { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer" } },
                  { "name": "offset", "in": "query", "required": false, "schema": { "type": "integer" } },
                  { "name": "pageNum", "in": "query", "required": false, "schema": { "type": "integer" } },
                  { "name": "perPage", "in": "query", "required": false, "schema": { "type": "integer" } },
                  { "name": "X-Custom-Header", "in": "header", "required": false, "schema": { "type": "string" } }
                ],
                "responses": {
                  "200": {
                    "description": "OK",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Task" } } }
                  }
                }
              }
            }
          },
          "components": {
            "parameters": {
              "OrgIdPath": {
                "name": "orgId",
                "in": "path",
                "required": true,
                "description": "Organization scope",
                "schema": { "type": "integer" }
              }
            },
            "schemas": {
              "TaskStatus": { "type": "string" },
              "Task": {
                "type": "object",
                "properties": {
                  "id": { "type": "string" },
                  "jobId": { "type": "string" },
                  "status": { "type": "string" },
                  "title": { "type": "string" }
                }
              }
            }
          }
        }
        """;

        var repo = new InMemoryTableMetadataRepository();
        var service = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);

        var result = await service.IngestOpenApiJsonAsync(
            spec, "jobs", "https://jobs.example.com");

        result.Success.ShouldBeTrue();
        var task = repo.Peek(new TableIdentifier("jobs", "api", "task"));
        task.ShouldNotBeNull();
        var parameters = task!.Table.HttpEndpoint!.Parameters;

        parameters.Select(static p => (p.Name, p.Location, p.Type, p.Format, p.Required, p.Description)).ShouldBe(
        [
            ("orgId", HttpParameterLocation.Path, "integer", (string?)null, true, "Organization scope"),
            ("jobId", HttpParameterLocation.Path, "string", "uuid", true, "Job identifier"),
            ("status", HttpParameterLocation.Query, "string", (string?)null, true, "Task status filter"),
            ("priority", HttpParameterLocation.Query, "integer", "int64", false, (string?)null)
        ]);
    }

    [Fact]
    public async Task IngestOpenApiJson_SynthesizesMissingPathPlaceholders_AndSwagger2Parameters()
    {
        const string spec = """
        {
          "swagger": "2.0",
          "info": { "title": "Legacy Jobs", "version": "1.0.0" },
          "paths": {
            "/projects/{projectKey}/builds/{buildId}": {
              "get": {
                "parameters": [
                  { "$ref": "#/parameters/BuildIdParam" },
                  { "name": "branch", "in": "query", "required": false, "type": "string" }
                ],
                "responses": {
                  "200": { "description": "OK", "schema": { "$ref": "#/definitions/Build" } }
                }
              }
            }
          },
          "parameters": {
            "BuildIdParam": {
              "name": "buildId",
              "in": "path",
              "required": true,
              "type": "integer",
              "format": "int64"
            }
          },
          "definitions": {
            "Build": {
              "type": "object",
              "properties": {
                "id": { "type": "integer" },
                "branch": { "type": "string" }
              }
            }
          }
        }
        """;

        var repo = new InMemoryTableMetadataRepository();
        var service = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);

        var result = await service.IngestOpenApiJsonAsync(
            spec, "ci", "https://ci.example.com");

        result.Success.ShouldBeTrue();
        var build = repo.Peek(new TableIdentifier("ci", "api", "build"));
        build.ShouldNotBeNull();
        build!.Table.HttpEndpoint!.Parameters.Select(static p => (p.Name, p.Location, p.Type, p.Format, p.Required)).ShouldBe(
        [
            ("buildId", HttpParameterLocation.Path, "integer", "int64", true),
            ("projectKey", HttpParameterLocation.Path, "string", (string?)null, true),
            ("branch", HttpParameterLocation.Query, "string", (string?)null, false)
        ]);
    }

    [Fact]
    public async Task HttpApiSync_FiltersConfiguredPaginationParams_AndDetectsParameterChanges()
    {
        const string openApi = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Jobs API", "version": "1.0.0" },
          "paths": {
            "/jobs/{jobId}/tasks": {
              "get": {
                "parameters": [
                  { "name": "jobId", "in": "path", "required": true, "schema": { "type": "string" } },
                  { "name": "cursorPage", "in": "query", "required": false, "schema": { "type": "integer" } },
                  { "name": "cursorLimit", "in": "query", "required": false, "schema": { "type": "integer" } },
                  { "name": "status", "in": "query", "required": false, "schema": { "type": "string" } }
                ],
                "responses": {
                  "200": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Task" } } } }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "Task": { "type": "object", "properties": { "id": { "type": "string" }, "status": { "type": "string" } } }
            }
          }
        }
        """;

        const string yaml = """
        sourceName: jobs
        baseUrl: https://jobs.example.com
        tables:
          task:
            pagination:
              strategy: offsetLimit
              pageParamName: cursorPage
              sizeParamName: cursorLimit
              defaultPageSize: 25
        """;

        var repo = new InMemoryTableMetadataRepository();
        var sync = new HttpApiSyncService(repo, new InMemoryAuditWriter());
        var caller = new HttpApiSyncCaller("S-1-5-21-SYNC", new TenantId("acme"), IsClusterAdmin: false, ViaSyncPath: true);

        var create = await sync.ApplyAsync(new HttpApiSyncRequest(caller, CommitSha,
            [new HttpApiSyncFile("apis/jobs.api.yaml", yaml), new HttpApiSyncFile("apis/jobs.openapi.json", openApi)]));
        create.Count(HttpApiSyncAction.Create).ShouldBe(1);

        var stored = await repo.GetTableMetadataAsync(new TableIdentifier("acme", "jobs", "task"));
        stored!.Table.HttpEndpoint!.Parameters.Select(static p => p.Name).ShouldBe(["jobId", "status"]);

        var updatedSpec = openApi.Replace("\"status\", \"in\": \"query\"", "\"priority\", \"in\": \"query\"", StringComparison.Ordinal);
        var update = await sync.ApplyAsync(new HttpApiSyncRequest(caller, "fedcba9876543210",
            [new HttpApiSyncFile("apis/jobs.api.yaml", yaml), new HttpApiSyncFile("apis/jobs.openapi.json", updatedSpec)]));
        update.Items.Single().Action.ShouldBe(HttpApiSyncAction.Update);

        var updatedStored = await repo.GetTableMetadataAsync(new TableIdentifier("acme", "jobs", "task"));
        updatedStored!.Table.HttpEndpoint!.Parameters.Select(static p => p.Name).ShouldBe(["jobId", "priority"]);
    }

    [Fact]
    public void CatalogGovernanceRatchet_Merge_PreservesAndRatchetsHttpOperationParameters()
    {
        var id = new TableIdentifier("jobs", "api", "task");
        var existing = new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = "jobs",
                SchemaName = "api",
                TableName = "task",
                DataSourceType = DataSourceType.HttpDeclarative,
                IsActive = true,
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://jobs.example.com",
                    PathTemplate = "/jobs/{jobId}/tasks",
                    Parameters =
                    [
                        new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: true, Description: "Job"),
                        new HttpEndpointParameter("scope", HttpParameterLocation.Query, "string", Required: true)
                    ]
                }
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "string" }]
        };

        // Incoming sync trying to weaken Required = true on 'scope' -> ratchet preserves Required = true and adds new optional arg.
        var incoming = existing with
        {
            Table = existing.Table with
            {
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://jobs.example.com",
                    PathTemplate = "/jobs/{jobId}/tasks",
                    Parameters =
                    [
                        new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: false),
                        new HttpEndpointParameter("scope", HttpParameterLocation.Query, "string", Required: false, Description: "Scope"),
                        new HttpEndpointParameter("status", HttpParameterLocation.Query, "string", Required: false)
                    ]
                }
            }
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);
        var mergedParams = merged.Table.HttpEndpoint!.Parameters;
        mergedParams.Count.ShouldBe(3);
        mergedParams[0].Required.ShouldBeTrue();
        mergedParams[1].Required.ShouldBeTrue();
        mergedParams[1].Description.ShouldBe("Scope");
        mergedParams[2].Name.ShouldBe("status");
        mergedParams[2].Required.ShouldBeFalse();
    }
}
