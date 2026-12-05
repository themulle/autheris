namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class OpenApiIngestionSecurityTests
{
    [Fact]
    public async Task IngestOpenApiJsonAsync_ExistingSqlTable_SkipsItemAndPreservesSqlRouting()
    {
        var tableId = new TableIdentifier("payments", "api", "x");
        var existingSql = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceType = "PostgreSQL",
                SourceName = "payments",
                SchemaName = "api",
                TableName = "x",
                DisplayName = "Existing SQL Table",
                IsActive = true,
                DataSourceType = DataSourceType.Sql,
                HttpEndpoint = null
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }],
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = new MaskingRule { RuleType = "REDACT" }
            }
        };

        var repo = new FakeMetadataRepository(existingSql);
        var service = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);

        const string spec = """
        {
          "openapi": "3.1.0",
          "info": { "title": "Conflicting API", "version": "1.0.0" },
          "servers": [ { "url": "https://api.example.com" } ],
          "paths": {
            "/v1/x": { "get": { "summary": "Get X" } }
          },
          "components": {
            "schemas": {
              "X": {
                "type": "object",
                "properties": {
                  "id": { "type": "string" }
                }
              }
            }
          }
        }
        """;

        var result = await service.IngestOpenApiJsonAsync(spec, domain: "payments");

        result.Success.ShouldBeTrue();
        result.IngestedTablesCount.ShouldBe(0);
        result.IngestedColumnsCount.ShouldBe(0);
        result.IngestedTableNames.ShouldBeEmpty();
        result.SkippedTableNames.ShouldNotBeNull();
        result.SkippedTableNames.ShouldContain("x");
        result.Warnings.ShouldContain(w => w.Contains("api.x", StringComparison.OrdinalIgnoreCase) && w.Contains("Sql", StringComparison.OrdinalIgnoreCase));

        repo.UpsertCount.ShouldBe(0);
        var stored = await repo.GetTableMetadataAsync(tableId);
        stored.ShouldNotBeNull();
        stored.Table.DataSourceType.ShouldBe(DataSourceType.Sql);
        stored.Table.HttpEndpoint.ShouldBeNull();
    }

    [Fact]
    public async Task IngestOpenApiJsonAsync_MixedSpecWithSqlConflictAndNewHttpSchema_SkipsConflictAndIngestsNewTable()
    {
        var sqlId = new TableIdentifier("payments", "api", "x");
        var existingSql = new TableMetadata
        {
            Identifier = sqlId,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceType = "PostgreSQL",
                SourceName = "payments",
                SchemaName = "api",
                TableName = "x",
                DisplayName = "Existing SQL Table",
                IsActive = true,
                DataSourceType = DataSourceType.Sql,
                HttpEndpoint = null
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };

        var repo = new FakeMetadataRepository(existingSql);
        var service = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);

        const string spec = """
        {
          "openapi": "3.1.0",
          "info": { "title": "Mixed API", "version": "1.0.0" },
          "servers": [ { "url": "https://api.example.com" } ],
          "paths": {
            "/v1/x": { "get": { "summary": "Get X" } },
            "/v1/y": { "get": { "summary": "Get Y" } }
          },
          "components": {
            "schemas": {
              "X": {
                "type": "object",
                "properties": {
                  "id": { "type": "string" }
                }
              },
              "Y": {
                "type": "object",
                "properties": {
                  "id": { "type": "string" },
                  "name": { "type": "string" }
                }
              }
            }
          }
        }
        """;

        var result = await service.IngestOpenApiJsonAsync(spec, domain: "payments");

        result.Success.ShouldBeTrue();
        result.IngestedTablesCount.ShouldBe(1);
        result.IngestedColumnsCount.ShouldBe(2);
        result.IngestedTableNames.ShouldBe(["y"]);
        result.SkippedTableNames.ShouldNotBeNull();
        result.SkippedTableNames.ShouldContain("x");

        repo.UpsertCount.ShouldBe(1);
        var storedSql = await repo.GetTableMetadataAsync(sqlId);
        storedSql.ShouldNotBeNull();
        storedSql.Table.DataSourceType.ShouldBe(DataSourceType.Sql);
        storedSql.Table.HttpEndpoint.ShouldBeNull();

        var storedNew = await repo.GetTableMetadataAsync(new TableIdentifier("payments", "api", "y"));
        storedNew.ShouldNotBeNull();
        storedNew.Table.DataSourceType.ShouldBe(DataSourceType.HttpDeclarative);
        storedNew.Table.HttpEndpoint.ShouldNotBeNull();
    }

    private const string ServerUrlSpecBody = """
        "info": { "title": "Svc API", "version": "1.0.0" },
        "paths": { "/v1/x": { "get": { "summary": "Get X" } } },
        "components": { "schemas": { "X": { "type": "object", "properties": { "id": { "type": "string" } } } } }
        """;

    [Theory]
    [InlineData("openapi3")]
    [InlineData("swagger2")]
    public async Task SEC_OpenApiIngestion_ServerUrlWithUserInfo_RejectedWithoutPersistingOrEchoingCredentials(string flavor)
    {
        var repo = new FakeMetadataRepository();
        var service = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);
        var spec = flavor == "openapi3"
            ? $$"""{ "openapi": "3.1.0", "servers": [ { "url": "https://svc:Pa55@api.example.com" } ], {{ServerUrlSpecBody}} }"""
            : $$"""{ "swagger": "2.0", "host": "svc:Pa55@api.example.com", "schemes": ["https"], "basePath": "/", {{ServerUrlSpecBody}} }""";

        var result = await service.IngestOpenApiJsonAsync(spec, domain: "svc");

        result.Success.ShouldBeFalse();
        repo.UpsertCount.ShouldBe(0);
        (await repo.GetAllTablesAsync()).ShouldBeEmpty();
        result.Warnings.ShouldNotBeEmpty();
        result.Warnings.ShouldAllBe(w => !w.Contains("Pa55", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task SEC_OpenApiIngestion_ServerUrlWithFragment_Rejected()
    {
        var repo = new FakeMetadataRepository();
        var service = new OpenApiIngestionService(repo, NullLogger<OpenApiIngestionService>.Instance);
        var spec = $$"""{ "openapi": "3.1.0", "servers": [ { "url": "https://api.example.com/#frag" } ], {{ServerUrlSpecBody}} }""";

        var result = await service.IngestOpenApiJsonAsync(spec, domain: "svc");

        result.Success.ShouldBeFalse();
        repo.UpsertCount.ShouldBe(0);
        (await repo.GetAllTablesAsync()).ShouldBeEmpty();
    }

    private sealed class FakeMetadataRepository : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _tables = new();

        public FakeMetadataRepository(params TableMetadata[] initial)
        {
            foreach (var table in initial)
            {
                _tables[table.Identifier] = table;
            }
        }

        public int UpsertCount { get; private set; }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_tables.TryGetValue(table, out var meta) ? meta : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_tables.Values.ToList());

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            _tables[metadata.Identifier] = metadata;
            UpsertCount++;
            return Task.FromResult(metadata);
        }

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);

        public Task FlushCatalogVersionAsync(CancellationToken ct = default) => Task.CompletedTask;
    }
}
