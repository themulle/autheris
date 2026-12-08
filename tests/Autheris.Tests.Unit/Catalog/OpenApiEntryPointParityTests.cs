namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class OpenApiEntryPointParityTests
{
    private const string ValidCommit = "0123456789abcdef";
    private const string NextCommit = "fedcba9876543210";

    private const string DevicesWithNestedSchemasSpec = """
    {
      "openapi": "3.0.3",
      "info": { "title": "Device Catalog API", "version": "1.0.0" },
      "servers": [ { "url": "https://devices.example.com" } ],
      "paths": {
        "/api/devices": {
          "get": {
            "responses": {
              "200": {
                "description": "OK",
                "content": {
                  "application/json": {
                    "schema": {
                      "type": "array",
                      "items": { "$ref": "#/components/schemas/DeviceDto" }
                    }
                  }
                }
              }
            }
          }
        },
        "/devices/tags": {
          "get": {
            "responses": {
              "200": {
                "description": "OK",
                "content": {
                  "application/json": {
                    "schema": {
                      "type": "array",
                      "items": { "$ref": "#/components/schemas/DeviceTagDto" }
                    }
                  }
                }
              }
            }
          }
        },
        "/devices/{id}/tags": {
          "get": {
            "responses": {
              "200": {
                "description": "OK",
                "content": {
                  "application/json": {
                    "schema": {
                      "type": "array",
                      "items": { "$ref": "#/components/schemas/DeviceScopedTagDto" }
                    }
                  }
                }
              }
            }
          }
        },
        "/jobs/{id}/tasks": {
          "get": {
            "responses": {
              "200": {
                "description": "OK",
                "content": {
                  "application/json": {
                    "schema": {
                      "type": "array",
                      "items": { "$ref": "#/components/schemas/TaskDto" }
                    }
                  }
                }
              }
            }
          }
        },
        "/devices/{id}/history/tasks": {
          "get": {
            "responses": {
              "200": {
                "description": "OK",
                "content": {
                  "application/json": {
                    "schema": {
                      "type": "array",
                      "items": { "$ref": "#/components/schemas/TaskDto" }
                    }
                  }
                }
              }
            }
          }
        }
      },
      "components": {
        "schemas": {
          "DeviceDto": {
            "type": "object",
            "properties": {
              "id": { "type": "string" },
              "address": { "$ref": "#/components/schemas/AddressDto" },
              "status": { "$ref": "#/components/schemas/DeviceStatus" }
            }
          },
          "DeviceTagDto": {
            "type": "object",
            "properties": {
              "tag": { "type": "string" }
            }
          },
          "DeviceScopedTagDto": {
            "type": "object",
            "properties": {
              "device_id": { "type": "string" },
              "tag": { "type": "string" }
            }
          },
          "TaskDto": {
            "type": "object",
            "properties": {
              "task_id": { "type": "string" }
            }
          },
          "AddressDto": {
            "type": "object",
            "properties": {
              "street": { "type": "string" },
              "city": { "type": "string" }
            }
          },
          "DeviceStatus": {
            "type": "string",
            "enum": ["ONLINE", "OFFLINE"]
          }
        }
      }
    }
    """;

    private static ClaimsPrincipal TenantAdminUser(string tenant = "acme", string role = "GovernanceAdmin") =>
        new(new ClaimsIdentity(
            [
                new Claim("user_sid", "S-1-5-21-ADMIN"),
                new Claim("tenant_id", tenant),
                new Claim(ClaimTypes.Role, role)
            ],
            "Test",
            ClaimTypes.Name,
            ClaimTypes.Role));

    private static DefaultHttpContext CreateHttpContext(string body, string tenant = "acme", string role = "GovernanceAdmin")
    {
        var context = new DefaultHttpContext { User = TenantAdminUser(tenant, role) };
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Request.ContentType = "application/json";
        return context;
    }

    [Fact]
    public async Task AllThreeEntryPoints_ResolveDtoPaths_SkipNestedAndEnums_AndHandleCollisionsIdentically()
    {
        // 1. POST /api/v1/governance/catalog/ingest-openapi
        var repo1 = new InMemoryTableMetadataRepository();
        var audit1 = AuditWriterTestServices.Over(new InMemoryAuditLogRepository());
        var ingestion1 = new OpenApiIngestionService(repo1, NullLogger<OpenApiIngestionService>.Instance);
        var useCase = new OpenApiIngestionUseCase(ingestion1, audit1);
        var httpContext1 = CreateHttpContext(DevicesWithNestedSchemasSpec);
        httpContext1.Request.QueryString = new QueryString("?domain=acme");

        var ep1Result = await GovernanceEndpoints.IngestOpenApiAsync(httpContext1, useCase);
        var ok1 = ep1Result.ShouldBeOfType<Ok<OpenApiIngestionResult>>();
        var res1 = ok1.Value!;

        res1.Success.ShouldBeTrue();
        res1.IngestedTableNames.ShouldBe(["devicedto", "devicetagdto", "devicescopedtagdto"]);
        res1.SkippedTableNames.ShouldNotBeNull();
        res1.SkippedTableNames!.ShouldContain("addressdto");
        res1.SkippedTableNames!.ShouldContain("devicestatus");
        res1.SkippedTableNames!.ShouldContain("taskdto");
        res1.Warnings.ShouldContain(w => w.Contains("AddressDto", StringComparison.Ordinal));
        res1.Warnings.ShouldContain(w => w.Contains("DeviceStatus", StringComparison.Ordinal));
        res1.Warnings.ShouldContain(w => w.Contains("TaskDto", StringComparison.Ordinal));

        repo1.Peek(new TableIdentifier("acme", "api", "devicedto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/api/devices");
        repo1.Peek(new TableIdentifier("acme", "api", "devicetagdto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/devices/tags");
        repo1.Peek(new TableIdentifier("acme", "api", "devicescopedtagdto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/devices/{id}/tags");
        repo1.Peek(new TableIdentifier("acme", "api", "addressdto")).ShouldBeNull();
        repo1.Peek(new TableIdentifier("acme", "api", "devicestatus")).ShouldBeNull();
        repo1.Peek(new TableIdentifier("acme", "api", "taskdto")).ShouldBeNull();

        // 2. POST /api/v1/catalog/datasources
        var repo2 = new InMemoryTableMetadataRepository();
        var audit2 = AuditWriterTestServices.Over(new InMemoryAuditLogRepository());
        var ingestion2 = new OpenApiIngestionService(repo2, NullLogger<OpenApiIngestionService>.Instance);
        var discovery = new CatalogDiscoveryService(
            repo2,
            audit2,
            Options.Create(new GatewayOptions()),
            openApiIngestionService: ingestion2,
            logger: NullLogger<CatalogDiscoveryService>.Instance);
        var httpContext2 = CreateHttpContext(string.Empty);
        var dsRequest = new DatasourceRegistrationRequest("devices-ds", "acme", SpecContent: DevicesWithNestedSchemasSpec);

        var ep2Result = await CatalogApiEndpoints.RegisterDatasourceHandler(dsRequest, discovery, httpContext2, default);
        var ok2 = ep2Result.ShouldBeOfType<Ok<DatasourceRegistrationResult>>();
        var res2 = ok2.Value!;

        res2.Success.ShouldBeTrue();
        res2.CreatedDatasets.ShouldBe(["devicedto", "devicetagdto", "devicescopedtagdto"]);
        res2.SkippedDatasets.ShouldContain("addressdto");
        res2.SkippedDatasets.ShouldContain("devicestatus");
        res2.SkippedDatasets.ShouldContain("taskdto");
        res2.Warnings.ShouldContain(w => w.Contains("AddressDto", StringComparison.Ordinal));
        res2.Warnings.ShouldContain(w => w.Contains("DeviceStatus", StringComparison.Ordinal));
        res2.Warnings.ShouldContain(w => w.Contains("TaskDto", StringComparison.Ordinal));

        repo2.Peek(new TableIdentifier("acme", "api", "devicedto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/api/devices");
        repo2.Peek(new TableIdentifier("acme", "api", "devicetagdto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/devices/tags");
        repo2.Peek(new TableIdentifier("acme", "api", "devicescopedtagdto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/devices/{id}/tags");
        repo2.Peek(new TableIdentifier("acme", "api", "addressdto")).ShouldBeNull();
        repo2.Peek(new TableIdentifier("acme", "api", "devicestatus")).ShouldBeNull();
        repo2.Peek(new TableIdentifier("acme", "api", "taskdto")).ShouldBeNull();

        // 3. Git sync (*.api.yaml + *.openapi.json)
        var repo3 = new InMemoryTableMetadataRepository();
        var audit3 = AuditWriterTestServices.Over(new InMemoryAuditLogRepository());
        var syncService = new HttpApiSyncService(repo3, audit3);
        const string apiYaml = """
            sourceName: devices
            baseUrl: https://devices.example.com
            """;
        var syncResult = await syncService.ApplyAsync(new HttpApiSyncRequest(
            new HttpApiSyncCaller(new Sid("S-1-5-21-SYNC"), new TenantId("acme"), IsClusterAdmin: false, ViaSyncPath: true),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/devices.api.yaml", apiYaml),
                new HttpApiSyncFile("apis/devices.openapi.json", DevicesWithNestedSchemasSpec)
            ]));

        syncResult.Items.Select(i => i.Name).ShouldBe(["devicedto", "devicetagdto", "devicescopedtagdto"]);
        syncResult.Warnings.ShouldContain(w => w.Contains("AddressDto", StringComparison.Ordinal));
        syncResult.Warnings.ShouldContain(w => w.Contains("DeviceStatus", StringComparison.Ordinal));
        syncResult.Warnings.ShouldContain(w => w.Contains("TaskDto", StringComparison.Ordinal));

        repo3.Peek(new TableIdentifier("acme", "devices", "devicedto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/api/devices");
        repo3.Peek(new TableIdentifier("acme", "devices", "devicetagdto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/devices/tags");
        repo3.Peek(new TableIdentifier("acme", "devices", "devicescopedtagdto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/devices/{id}/tags");
        // Nested DTOs and enums never become IsActive=true tables in Git sync.
        repo3.Peek(new TableIdentifier("acme", "devices", "addressdto")).ShouldBeNull();
        repo3.Peek(new TableIdentifier("acme", "devices", "devicestatus")).ShouldBeNull();
        repo3.Peek(new TableIdentifier("acme", "devices", "taskdto")).ShouldBeNull();
    }

    [Fact]
    public async Task HttpApiSync_PreviouslySyncedNestedDto_IsSoftDeactivated()
    {
        var repo = new InMemoryTableMetadataRepository();
        var existingNestedId = new TableIdentifier("acme", "devices", "addressdto");
        repo.Add(new TableMetadata
        {
            Identifier = existingNestedId,
            OwnerTenantId = "acme",
            Table = new Table
            {
                SourceName = "acme",
                SchemaName = "devices",
                TableName = "addressdto",
                DataSourceType = DataSourceType.HttpDeclarative,
                DocumentationSource = HttpApiSyncService.ManagedDocumentationSource,
                IsActive = true,
                SourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    [HttpApiSyncService.ManagedByMetaKey] = HttpApiSyncService.ManagedByMetaValue,
                    [HttpApiSyncService.ApiSourceMetaKey] = "devices"
                },
                HttpEndpoint = new HttpEndpointDescriptor { BaseUrl = "https://devices.example.com", PathTemplate = "/addressdto" }
            },
            Columns = [new TableColumn { ColumnName = "street", DataType = "string" }]
        });

        var audit = AuditWriterTestServices.Over(new InMemoryAuditLogRepository());
        var syncService = new HttpApiSyncService(repo, audit);
        const string apiYaml = """
            sourceName: devices
            baseUrl: https://devices.example.com
            """;

        var plan = await syncService.PlanAsync(new HttpApiSyncRequest(
            new HttpApiSyncCaller(new Sid("S-1-5-21-SYNC"), new TenantId("acme"), IsClusterAdmin: false, ViaSyncPath: true),
            NextCommit,
            [
                new HttpApiSyncFile("apis/devices.api.yaml", apiYaml),
                new HttpApiSyncFile("apis/devices.openapi.json", DevicesWithNestedSchemasSpec)
            ]));

        var result = await syncService.ApplyAsync(new HttpApiSyncRequest(
            new HttpApiSyncCaller(new Sid("S-1-5-21-SYNC"), new TenantId("acme"), IsClusterAdmin: false, ViaSyncPath: true),
            NextCommit,
            [
                new HttpApiSyncFile("apis/devices.api.yaml", apiYaml),
                new HttpApiSyncFile("apis/devices.openapi.json", DevicesWithNestedSchemasSpec)
            ],
            PlanHash: plan.PlanHash));

        result.Items.Single(i => i.Name == "addressdto").Action.ShouldBe(HttpApiSyncAction.Deactivate);
        repo.Peek(existingNestedId)!.Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_Reingestion_PreservesExistingEndpointPathAndBaseUrl_AndWarnsOnDrift()
    {
        var tableId = new TableIdentifier("acme", "api", "devicedto");
        var repo = new InMemoryTableMetadataRepository();
        repo.Add(new TableMetadata
        {
            Identifier = tableId,
            Table = new Table
            {
                SchemaName = "api",
                TableName = "devicedto",
                DisplayName = "DeviceDto",
                IsActive = true,
                DataSourceType = DataSourceType.HttpDeclarative,
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://devices.example.com",
                    PathTemplate = "/legacy/custom-devices",
                    Method = "GET"
                }
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "string" }]
        });

        const string specWithNewPath = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Device Catalog API", "version": "2.0.0" },
          "servers": [ { "url": "https://devices.example.com" } ],
          "paths": {
            "/api/v2/devices": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "type": "array", "items": { "$ref": "#/components/schemas/DeviceDto" } }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceDto": {
                "type": "object",
                "properties": { "id": { "type": "string" } }
              }
            }
          }
        }
        """;

        var service = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);
        var result = await service.IngestOpenApiJsonAsync(specWithNewPath, domain: "acme");

        result.Success.ShouldBeTrue();
        var stored = repo.Peek(tableId)!;
        stored.Table.HttpEndpoint!.BaseUrl.ShouldBe("https://devices.example.com");
        stored.Table.HttpEndpoint.PathTemplate.ShouldBe("/legacy/custom-devices");
        result.Warnings.ShouldContain(w => w.Contains("existing endpoint", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AllThreeEntryPoints_RejectUnsafeAutherisPathOverrideIdentically()
    {
        const string badOverrideSpec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Override API", "version": "1.0.0" },
          "servers": [ { "url": "https://devices.example.com" } ],
          "paths": {
            "/api/devices": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "$ref": "#/components/schemas/DeviceDto" }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceDto": {
                "type": "object",
                "x-autheris-path": "//evil.example/steal",
                "properties": { "id": { "type": "string" } }
              }
            }
          }
        }
        """;

        var repo1 = new InMemoryTableMetadataRepository();
        var ingestion1 = new OpenApiIngestionService(repo1, NullLogger<OpenApiIngestionService>.Instance);
        var res1 = await ingestion1.IngestOpenApiJsonAsync(badOverrideSpec, domain: "acme");
        res1.IngestedTablesCount.ShouldBe(0);
        res1.SkippedTableNames.ShouldNotBeNull();
        res1.SkippedTableNames!.ShouldContain("devicedto");
        res1.Warnings.ShouldContain(w => w.Contains("x-autheris-path", StringComparison.Ordinal));

        var repo2 = new InMemoryTableMetadataRepository();
        var discovery = new CatalogDiscoveryService(
            repo2,
            AuditWriterTestServices.Over(new InMemoryAuditLogRepository()),
            Options.Create(new GatewayOptions()),
            openApiIngestionService: new OpenApiIngestionService(repo2, NullLogger<OpenApiIngestionService>.Instance),
            logger: NullLogger<CatalogDiscoveryService>.Instance);
        var res2 = await discovery.RegisterDatasourceAsync(
            new DatasourceRegistrationRequest("ds", "acme", SpecContent: badOverrideSpec),
            new RequestContext(new TenantId("acme"), new Sid("S-1-5-21-ADMIN"), ["GovernanceAdmin"]));
        res2.CreatedDatasetsCount.ShouldBe(0);
        res2.SkippedDatasets.ShouldContain("devicedto");
        res2.Warnings.ShouldContain(w => w.Contains("x-autheris-path", StringComparison.Ordinal));

        var repo3 = new InMemoryTableMetadataRepository();
        var syncService = new HttpApiSyncService(repo3, AuditWriterTestServices.Over(new InMemoryAuditLogRepository()));
        var res3 = await syncService.PlanAsync(new HttpApiSyncRequest(
            new HttpApiSyncCaller(new Sid("S-1-5-21-SYNC"), new TenantId("acme"), ViaSyncPath: true),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/devices.api.yaml", "sourceName: devices\nbaseUrl: https://devices.example.com\n"),
                new HttpApiSyncFile("apis/devices.openapi.json", badOverrideSpec)
            ]));
        res3.Items.ShouldBeEmpty();
        res3.Warnings.ShouldContain(w => w.Contains("x-autheris-path", StringComparison.Ordinal));
    }

    [Fact]
    public async Task HttpApiSync_OpenApiYaml_ResolvesDtoArrayAndSkipsNestedEnumWithoutActiveTables()
    {
        const string openApiYaml = """
            openapi: 3.0.3
            info:
              title: Fleet YAML API
              version: 1.0.0
            paths:
              /api/devices:
                get:
                  responses:
                    "200":
                      description: ok
                      content:
                        application/json:
                          schema:
                            type: array
                            items:
                              $ref: "#/components/schemas/DeviceDto"
            components:
              schemas:
                DeviceDto:
                  type: object
                  properties:
                    id:
                      type: string
                    address:
                      $ref: "#/components/schemas/AddressDto"
                AddressDto:
                  type: object
                  properties:
                    city:
                      type: string
                DeviceStatus:
                  type: string
                  enum: [ACTIVE, RETIRED]
            """;

        var repo = new InMemoryTableMetadataRepository();
        var syncService = new HttpApiSyncService(repo, AuditWriterTestServices.Over(new InMemoryAuditLogRepository()));
        var result = await syncService.ApplyAsync(new HttpApiSyncRequest(
            new HttpApiSyncCaller(new Sid("S-1-5-21-SYNC"), new TenantId("acme"), ViaSyncPath: true),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/fleet.api.yaml", "sourceName: fleet\nbaseUrl: https://fleet.example.com\n"),
                new HttpApiSyncFile("apis/fleet.openapi.yaml", openApiYaml)
            ]));

        result.Items.Select(i => i.Name).ShouldBe(["devicedto"]);
        repo.Peek(new TableIdentifier("acme", "fleet", "devicedto"))!.Table.HttpEndpoint!.PathTemplate.ShouldBe("/api/devices");
        repo.Peek(new TableIdentifier("acme", "fleet", "devicedto"))!.Table.IsActive.ShouldBeTrue();
        repo.Peek(new TableIdentifier("acme", "fleet", "addressdto")).ShouldBeNull();
        repo.Peek(new TableIdentifier("acme", "fleet", "devicestatus")).ShouldBeNull();
        result.Warnings.ShouldContain(w => w.Contains("AddressDto", StringComparison.Ordinal));
        result.Warnings.ShouldContain(w => w.Contains("DeviceStatus", StringComparison.Ordinal));
    }
}
