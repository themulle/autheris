namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class HttpEndpointPerTableConfigAndOpenApiTests
{
    private const string CommitSha = "0123456789abcdef";
    private static readonly Sid SyncSid = new("S-1-5-21-9000-SYNC");
    private static readonly TenantId AcmeTenant = new("acme");

    [Fact]
    public async Task OpenApiIngestion_ParsesPaginationAndJsonRootPathExtensions_AndEmitsDryRunHintsOnly()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Orders API", "version": "1.0.0" },
          "servers": [ { "url": "https://orders.example.com" } ],
          "paths": {
            "/v1/customers": {
              "get": {
                "x-autheris-pagination": {
                  "strategy": "offsetLimit",
                  "pageParamName": "resultOffset",
                  "sizeParamName": "resultLimit",
                  "zeroIndexedPage": true,
                  "defaultPageSize": 25,
                  "maxPages": 12
                },
                "x-autheris-json-root-path": "data.customers",
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "$ref": "#/components/schemas/Customer" }
                      }
                    }
                  }
                }
              }
            },
            "/v1/orders": {
              "get": {
                "parameters": [
                  { "name": "page", "in": "query", "schema": { "type": "integer" } },
                  { "name": "pageSize", "in": "query", "schema": { "type": "integer" } }
                ],
                "x-autheris-json-root-path": "data.orders",
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "$ref": "#/components/schemas/Order" }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "Customer": {
                "type": "object",
                "properties": { "id": { "type": "string" } }
              },
              "Order": {
                "type": "object",
                "properties": { "orderId": { "type": "string" } }
              }
            }
          }
        }
        """;

        var repo = new InMemoryTableMetadataRepository();
        var svc = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);

        var dryRunResult = await svc.IngestOpenApiJsonAsync(spec, domain: "acme", defaultBaseUrl: null, auth: null, dryRun: true);
        dryRunResult.Success.ShouldBeTrue();
        dryRunResult.Warnings.ShouldContain(w =>
            w.Contains("Order", StringComparison.Ordinal) &&
            w.Contains("page", StringComparison.Ordinal) &&
            w.Contains("pageSize", StringComparison.Ordinal));
        dryRunResult.Warnings.ShouldNotContain(w => w.Contains("Customer", StringComparison.Ordinal) && w.Contains("pagination hint", StringComparison.OrdinalIgnoreCase));

        var applyResult = await svc.IngestOpenApiJsonAsync(spec, domain: "acme", defaultBaseUrl: null, auth: null, dryRun: false);
        applyResult.Success.ShouldBeTrue();
        applyResult.Warnings.ShouldNotContain(w => w.Contains("pagination hint", StringComparison.OrdinalIgnoreCase));

        var customer = repo.Peek(new TableIdentifier("acme", "api", "customer"));
        customer.ShouldNotBeNull();
        customer!.Table.HttpEndpoint!.JsonRootPath.ShouldBe("data.customers");
        customer.Table.HttpEndpoint.Pagination.ShouldNotBeNull();
        customer.Table.HttpEndpoint.Pagination!.Strategy.ShouldBe(HttpPaginationStrategy.OffsetLimit);
        customer.Table.HttpEndpoint.Pagination.PageParamName.ShouldBe("resultOffset");
        customer.Table.HttpEndpoint.Pagination.SizeParamName.ShouldBe("resultLimit");
        customer.Table.HttpEndpoint.Pagination.ZeroIndexedPage.ShouldBeTrue();
        customer.Table.HttpEndpoint.Pagination.DefaultPageSize.ShouldBe(25);
        customer.Table.HttpEndpoint.Pagination.MaxPages.ShouldBe(12);

        // Order had page/pageSize query parameters without x-autheris-pagination: never applied silently!
        var order = repo.Peek(new TableIdentifier("acme", "api", "order"));
        order.ShouldNotBeNull();
        order!.Table.HttpEndpoint!.JsonRootPath.ShouldBe("data.orders");
        order.Table.HttpEndpoint.Pagination.ShouldBeNull();
    }

    [Fact]
    public async Task OpenApiResolver_Swagger2RefQueryParams_EmitsSuggestionWithoutApplyingSilently()
    {
        const string swagger2 = """
        {
          "swagger": "2.0",
          "info": { "title": "Legacy API", "version": "1.0" },
          "host": "legacy.example.com",
          "parameters": {
            "OffsetParam": { "name": "resultOffset", "in": "query", "type": "integer" },
            "LimitParam": { "name": "resultLimit", "in": "query", "type": "integer" }
          },
          "paths": {
            "/invoices": {
              "get": {
                "parameters": [
                  { "$ref": "#/parameters/OffsetParam" },
                  { "$ref": "#/parameters/LimitParam" }
                ],
                "x-autheris-json-root-path": "payload.items",
                "responses": {
                  "200": {
                    "description": "ok",
                    "schema": { "$ref": "#/definitions/Invoice" }
                  }
                }
              }
            }
          },
          "definitions": {
            "Invoice": {
              "type": "object",
              "properties": { "id": { "type": "string" } }
            }
          }
        }
        """;

        using var doc = JsonDocument.Parse(swagger2);
        var resolution = OpenApiOperationSchemaResolver.Resolve(doc.RootElement, "OpenApi");

        resolution.SchemasFound.ShouldBeTrue();
        var invoice = resolution.ResolvedSchemas.ShouldHaveSingleItem();
        invoice.JsonRootPath.ShouldBe("payload.items");
        invoice.Pagination.ShouldBeNull();
        invoice.SuggestedPaginationHint.ShouldNotBeNull();
        invoice.SuggestedPaginationHint!.ShouldContain("resultOffset");
        invoice.SuggestedPaginationHint.ShouldContain("resultLimit");
        await Task.CompletedTask;
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("$.data.items[*]")]
    [InlineData("../secret")]
    [InlineData("data..items")]
    [InlineData("data items")]
    [InlineData("")]
    public async Task OpenApiExtension_InvalidJsonRootPath_FailClosedWithWarning(string jsonRootPath)
    {
        var spec = $$"""
        {
          "openapi": "3.0.3",
          "info": { "title": "Security API", "version": "1.0.0" },
          "servers": [ { "url": "https://sec.example.com" } ],
          "paths": {
            "/items": {
              "get": {
                "x-autheris-json-root-path": "{{jsonRootPath}}",
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "$ref": "#/components/schemas/Item" }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "Item": {
                "type": "object",
                "properties": { "id": { "type": "string" } }
              }
            }
          }
        }
        """;

        var repo = new InMemoryTableMetadataRepository();
        var svc = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);
        var result = await svc.IngestOpenApiJsonAsync(spec, domain: "acme");

        result.Success.ShouldBeTrue();
        var item = repo.Peek(new TableIdentifier("acme", "api", "item"));
        item.ShouldNotBeNull();
        item!.Table.HttpEndpoint!.JsonRootPath.ShouldBeNull();
        result.Warnings.ShouldContain(w => w.Contains("x-autheris-json-root-path", StringComparison.Ordinal));
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("""{"strategy":"offsetLimit","enforceSameHost":false}""")]
    [InlineData("""{"strategy":"offsetLimit","pageParamName":"tenant_id"}""")]
    [InlineData("""{"strategy":"offsetLimit","unknownField":true}""")]
    [InlineData("""{"strategy":"offsetLimit","zeroIndexedPage":"yes"}""")]
    [InlineData("""{"strategy":"bogus"}""")]
    [InlineData("""{"strategy":"offsetLimit","maxPages":999999}""")]
    public async Task OpenApiExtension_InvalidPagination_FailClosedWithWarning(string paginationJson)
    {
        var spec = $$"""
        {
          "openapi": "3.0.3",
          "info": { "title": "Security API", "version": "1.0.0" },
          "servers": [ { "url": "https://sec.example.com" } ],
          "paths": {
            "/items": {
              "get": {
                "x-autheris-pagination": {{paginationJson}},
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "$ref": "#/components/schemas/Item" }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "Item": {
                "type": "object",
                "properties": { "id": { "type": "string" } }
              }
            }
          }
        }
        """;

        var repo = new InMemoryTableMetadataRepository();
        var svc = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);
        var result = await svc.IngestOpenApiJsonAsync(spec, domain: "acme");

        result.Success.ShouldBeTrue();
        var item = repo.Peek(new TableIdentifier("acme", "api", "item"));
        item.ShouldNotBeNull();
        item!.Table.HttpEndpoint!.Pagination.ShouldBeNull();
        result.Warnings.ShouldContain(w => w.Contains("x-autheris-pagination", StringComparison.Ordinal));
    }

    [Fact]
    public async Task HttpApiSync_PerTableStrategiesJsonRootPathAndOverrides_ApplyAndDetectDiffs()
    {
        const string openApi = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Multi Table API", "version": "1.0.0" },
          "paths": {
            "/v1/customers": {
              "get": {
                "x-autheris-json-root-path": "default.customers",
                "x-autheris-pagination": { "strategy": "page", "pageParamName": "p", "sizeParamName": "s" },
                "responses": { "200": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Customer" } } } } }
              }
            },
            "/v1/orders": {
              "get": {
                "responses": { "200": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Order" } } } } }
              }
            },
            "/v1/events": {
              "get": {
                "responses": { "200": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Event" } } } } }
              }
            }
          },
          "components": {
            "schemas": {
              "Customer": { "type": "object", "properties": { "id": { "type": "string" } } },
              "Order": { "type": "object", "properties": { "id": { "type": "string" } } },
              "Event": { "type": "object", "properties": { "id": { "type": "string" } } }
            }
          }
        }
        """;

        const string apiYaml = """
        sourceName: billing
        baseUrl: https://billing.example.com
        defaultPagination:
          strategy: offsetLimit
          defaultPageSize: 30
        tables:
          customer:
            jsonRootPath: data.customers
            pagination:
              strategy: offsetLimit
              pageParamName: resultOffset
              sizeParamName: resultLimit
              zeroIndexedPage: true
              defaultPageSize: 20
          order:
            jsonRootPath: data.orders
            pagination:
              strategy: page
              pageParamName: page
              sizeParamName: pageSize
              defaultPageSize: 40
          event:
            pagination:
              strategy: none
          unknown_table:
            jsonRootPath: data.ignored
        """;

        var repo = new InMemoryTableMetadataRepository();
        var sync = new HttpApiSyncService(repo, new InMemoryAuditWriter());
        var caller = new HttpApiSyncCaller(SyncSid, AcmeTenant, IsClusterAdmin: false, ViaSyncPath: true);

        var applied = await sync.ApplyAsync(new HttpApiSyncRequest(
            caller,
            CommitSha,
            [
                new HttpApiSyncFile("apis/billing.api.yaml", apiYaml),
                new HttpApiSyncFile("apis/billing.openapi.json", openApi)
            ]));

        applied.Warnings.ShouldContain(w => w.Contains("unknown_table", StringComparison.Ordinal));
        applied.Count(HttpApiSyncAction.Create).ShouldBe(3);

        var customer = await repo.GetTableMetadataAsync(new TableIdentifier("acme", "billing", "customer"));
        customer!.Table.HttpEndpoint!.JsonRootPath.ShouldBe("data.customers");
        customer.Table.HttpEndpoint.Pagination!.Strategy.ShouldBe(HttpPaginationStrategy.OffsetLimit);
        customer.Table.HttpEndpoint.Pagination.PageParamName.ShouldBe("resultOffset");
        customer.Table.HttpEndpoint.Pagination.SizeParamName.ShouldBe("resultLimit");
        customer.Table.HttpEndpoint.Pagination.ZeroIndexedPage.ShouldBeTrue();

        var order = await repo.GetTableMetadataAsync(new TableIdentifier("acme", "billing", "order"));
        order!.Table.HttpEndpoint!.JsonRootPath.ShouldBe("data.orders");
        order.Table.HttpEndpoint.Pagination!.Strategy.ShouldBe(HttpPaginationStrategy.PageNumber);
        order.Table.HttpEndpoint.Pagination.PageParamName.ShouldBe("page");
        order.Table.HttpEndpoint.Pagination.SizeParamName.ShouldBe("pageSize");

        // strategy: none overrides source defaultPagination so Event is unpaged.
        var evt = await repo.GetTableMetadataAsync(new TableIdentifier("acme", "billing", "event"));
        evt!.Table.HttpEndpoint!.Pagination.ShouldBeNull();

        // Changing jsonRootPath must trigger an Update (EndpointsEqual covers JsonRootPath).
        var updatedYaml = apiYaml.Replace("data.orders", "payload.orders", StringComparison.Ordinal);
        var diff = await sync.ApplyAsync(new HttpApiSyncRequest(
            caller,
            "fedcba9876543210",
            [
                new HttpApiSyncFile("apis/billing.api.yaml", updatedYaml),
                new HttpApiSyncFile("apis/billing.openapi.json", openApi)
            ]));

        diff.Items.Single(i => i.Name == "order").Action.ShouldBe(HttpApiSyncAction.Update);
        diff.Items.Single(i => i.Name == "customer").Action.ShouldBe(HttpApiSyncAction.Unchanged);
        (await repo.GetTableMetadataAsync(new TableIdentifier("acme", "billing", "order")))!
            .Table.HttpEndpoint!.JsonRootPath.ShouldBe("payload.orders");
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("tables:\n  customer:\n    jsonRootPath: $.data.items")]
    [InlineData("tables:\n  customer:\n    pagination:\n      strategy: offsetLimit\n      pageParamName: tenant_id")]
    [InlineData("tables:\n  customer:\n    pagination:\n      pageParamName: offset")]
    public void HttpApiSyncParser_InvalidPerTableYaml_RejectsFailClosed(string invalidSection)
    {
        var yaml = "sourceName: crm\nbaseUrl: https://crm.example.com\n" + invalidSection;
        const string spec = """{"openapi":"3.0.3","paths":{},"components":{"schemas":{}}}""";

        var ex = Should.Throw<HttpApiSyncRejectedException>(() => HttpApiSyncFileParser.Parse(
        [
            new HttpApiSyncFile("apis/crm.api.yaml", yaml),
            new HttpApiSyncFile("apis/crm.openapi.json", spec)
        ]));

        ex.Reason.ShouldBe(HttpApiSyncReasons.FieldInvalid);
    }

    [Fact]
    public void CatalogGovernanceRatchet_Merge_PreservesPaginationAndJsonRootPathAcrossCatalogAndOpenApiMerges()
    {
        var id = new TableIdentifier("crm", "api", "customers");
        var existingHttp = new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = "crm",
                SchemaName = "api",
                TableName = "customers",
                DataSourceType = DataSourceType.HttpDeclarative,
                IsActive = true,
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://crm.example.com",
                    PathTemplate = "/v1/customers",
                    JsonRootPath = "data.customers",
                    Pagination = new HttpPaginationConfig(HttpPaginationStrategy.OffsetLimit, "resultOffset", "resultLimit")
                }
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "string" }]
        };

        var catalogSnapshot = new TableMetadata
        {
            Identifier = id,
            Table = new Table { SourceName = "crm", SchemaName = "api", TableName = "customers", DocumentationSource = "DataCatalog", IsActive = true },
            Columns = existingHttp.Columns
        };

        var afterCatalogSync = CatalogGovernanceRatchet.Merge(catalogSnapshot, existingHttp);
        afterCatalogSync.Table.HttpEndpoint.ShouldBeSameAs(existingHttp.Table.HttpEndpoint);
        afterCatalogSync.Table.HttpEndpoint!.JsonRootPath.ShouldBe("data.customers");
        afterCatalogSync.Table.HttpEndpoint.Pagination!.PageParamName.ShouldBe("resultOffset");

        // OpenAPI re-ingestion cannot wipe existing pagination/jsonRootPath, and fills unset fields if absent before.
        var unconfiguredExisting = existingHttp with
        {
            Table = existingHttp.Table with
            {
                HttpEndpoint = new HttpEndpointDescriptor { BaseUrl = "https://crm.example.com", PathTemplate = "/v1/customers" }
            }
        };
        var incomingWithConfig = existingHttp;
        var afterBackfill = CatalogGovernanceRatchet.Merge(incomingWithConfig, unconfiguredExisting);
        afterBackfill.Table.HttpEndpoint!.JsonRootPath.ShouldBe("data.customers");
        afterBackfill.Table.HttpEndpoint.Pagination!.PageParamName.ShouldBe("resultOffset");
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task RegisterDatasource_AppliesValidHttpConfig_AndRejectsInvalidJsonRootPathFailClosed()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Reg API", "version": "1.0.0" },
          "paths": {
            "/items": {
              "get": {
                "responses": { "200": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Item" } } } } }
              }
            }
          },
          "components": { "schemas": { "Item": { "type": "object", "properties": { "id": { "type": "string" } } } } }
        }
        """;

        var repo = new InMemoryTableMetadataRepository();
        var ingestion = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);
        var discovery = new CatalogDiscoveryService(
            repo,
            new InMemoryAuditWriter(),
            Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() }),
            visibilityService: null,
            secretProvider: new InMemoryKeyVaultSecretProvider(),
            openApiIngestionService: ingestion,
            searchEngine: null,
            logger: NullLogger<CatalogDiscoveryService>.Instance);

        var context = new RequestContext(AcmeTenant, new Sid("S-1-ADMIN"), ["GovernanceAdmin"]);
        var validReq = new DatasourceRegistrationRequest(
            Name: "regapi",
            Domain: "acme",
            SpecContent: spec,
            BaseUrl: "https://reg.example.com",
            JsonRootPath: "data.items",
            Pagination: new HttpPaginationConfig(HttpPaginationStrategy.OffsetLimit, "resultOffset", "resultLimit"));

        var res = await discovery.RegisterDatasourceAsync(validReq, context);
        res.Success.ShouldBeTrue();
        var item = repo.Peek(new TableIdentifier("acme", "api", "item"));
        item.ShouldNotBeNull();
        item!.Table.HttpEndpoint!.JsonRootPath.ShouldBe("data.items");
        item.Table.HttpEndpoint.Pagination!.PageParamName.ShouldBe("resultOffset");

        var invalidReq = validReq with { JsonRootPath = "$.bad[*]" };
        var httpContext = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-ADMIN"), new Claim(ClaimTypes.Role, "GovernanceAdmin"), new Claim("tenant_id", "acme")], "Test"))
        };
        var handlerResult = await CatalogApiEndpoints.RegisterDatasourceHandler(invalidReq, discovery, httpContext, CancellationToken.None);
        ((IStatusCodeHttpResult)handlerResult).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }
}
