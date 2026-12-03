namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Analysis;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class Issue1436QueryAnalysisSecurityTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");

    private static ClaimsPrincipal Caller(TenantId tenant) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-USER"), new("tenant_id", tenant.Value)], "Bearer"));

    private static TableMetadata Table(string domain, string schema, string name, TenantId? ownerTenant, bool isActive = true) => new()
    {
        Identifier = new TableIdentifier(domain, schema, name),
        OwnerTenantId = ownerTenant?.Value,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = domain,
            SchemaName = schema,
            TableName = name,
            Description = name,
            IsActive = isActive
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "total", DataType = "decimal" }
        ]
    };

    [Fact]
    public async Task ForeignTenantTable_ProducesIdenticalUnknownTableDiagnosticAsMissing_AndNoMissingConsents()
    {
        var foreign = Table("sales", "dbo", "secret_orders", TenantB);
        var missingRepo = new CountingTableMetadataRepository([]);
        var foreignRepo = new CountingTableMetadataRepository([foreign]);

        var missingSvc = new QueryAnalysisService(missingRepo, new InMemoryConsentRepository());
        var foreignSvc = new QueryAnalysisService(foreignRepo, new InMemoryConsentRepository());

        var sql = "SELECT id, total FROM sales.dbo.secret_orders";
        var missingRes = await missingSvc.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql(sql, name: "q")], Caller(TenantA));
        var foreignRes = await foreignSvc.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql(sql, name: "q")], Caller(TenantA));

        foreignRes.ValidationReport.Diagnostics.Select(d => (d.Code, d.Dataset, d.Column, d.Message))
            .ShouldBe(missingRes.ValidationReport.Diagnostics.Select(d => (d.Code, d.Dataset, d.Column, d.Message)));
        foreignRes.ValidationReport.Diagnostics.ShouldContain(d => d.Code == QueryDiagnosticCodes.UnknownTable);
        foreignRes.AccessRequirements.MissingConsents.ShouldBeEmpty();
        foreignRes.ValidationReport.OutputColumns.ShouldBeEmpty();
    }

    [Fact]
    public async Task UnqualifiedForeignTenantTable_ProducesUnknownTableDiagnostic()
    {
        var foreign = Table("sales", "dbo", "payroll", TenantB);
        var repo = new CountingTableMetadataRepository([foreign]);
        var svc = new QueryAnalysisService(repo, new InMemoryConsentRepository());

        var res = await svc.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql("SELECT id FROM payroll", name: "q")], Caller(TenantA));

        res.ValidationReport.Diagnostics.ShouldContain(d => d.Code == QueryDiagnosticCodes.UnknownTable);
        res.AccessRequirements.MissingConsents.ShouldBeEmpty();
        repo.GetAllCalls.ShouldBe(0);
    }

    [Fact]
    public async Task UnqualifiedAmbiguousNameInSameTenant_StaysUnknownTable_WhileQualifiedResolves()
    {
        var t1 = Table("sales", "dbo", "orders", TenantA);
        var t2 = Table("finance", "dbo", "orders", TenantA);
        var repo = new CountingTableMetadataRepository([t1, t2]);
        var svc = new QueryAnalysisService(repo, new InMemoryConsentRepository());

        var ambiguous = await svc.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql("SELECT id FROM orders", name: "q")], Caller(TenantA));
        ambiguous.ValidationReport.Diagnostics.ShouldContain(d => d.Code == QueryDiagnosticCodes.UnknownTable);
        ambiguous.AccessRequirements.MissingConsents.ShouldBeEmpty();

        var qualified = await svc.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql("SELECT id FROM sales.dbo.orders", name: "q")], Caller(TenantA));
        qualified.ValidationReport.Diagnostics.ShouldNotContain(d => d.Code == QueryDiagnosticCodes.UnknownTable);
        qualified.AccessRequirements.MissingConsents.ShouldContain(m => m.Dataset == t1.Identifier.ToString());
    }

    [Fact]
    public async Task BoundedRepositoryReads_NeverCallsGetAllTablesAsync_AndBatchesThreePartLookups()
    {
        var catalog = new List<TableMetadata>();
        for (var i = 0; i < 500; i++)
        {
            catalog.Add(Table("sales", "dbo", $"table_{i:D3}", TenantA));
        }

        var repo = new CountingTableMetadataRepository(catalog);
        var svc = new QueryAnalysisService(repo, new InMemoryConsentRepository());

        var queries = new[]
        {
            QueryAnalysisItem.FromSql("SELECT id FROM sales.dbo.table_001", name: "q1"),
            QueryAnalysisItem.FromSql("SELECT id FROM sales.dbo.table_100", name: "q2"),
            QueryAnalysisItem.FromSql("SELECT id FROM sales.dbo.table_250", name: "q3"),
            QueryAnalysisItem.FromSql("SELECT id FROM sales.dbo.table_499", name: "q4")
        };

        var res = await svc.AnalyzeQueriesAsync(queries, Caller(TenantA));

        repo.GetAllCalls.ShouldBe(0);
        repo.BatchCalls.ShouldBe(1);
        repo.QueryCalls.ShouldBe(0);
        res.AccessRequirements.MissingConsents.Count.ShouldBe(4);
    }

    private sealed class CountingTableMetadataRepository(IReadOnlyList<TableMetadata> tables) : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _byId = tables.ToDictionary(t => t.Identifier);

        public int GetAllCalls { get; private set; }
        public int BatchCalls { get; private set; }
        public int QueryCalls { get; private set; }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_byId.TryGetValue(table, out var meta) && meta.Table.IsActive ? meta : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default)
        {
            GetAllCalls++;
            return Task.FromResult<IReadOnlyList<TableMetadata>>(tables.Where(t => t.Table.IsActive).ToList());
        }

        public Task<IReadOnlyList<TableMetadata?>> GetTableMetadataBatchAsync(IReadOnlyList<TableIdentifier> requested, CancellationToken ct = default)
        {
            BatchCalls++;
            IReadOnlyList<TableMetadata?> result = requested.Select(id => _byId.TryGetValue(id, out var m) && m.Table.IsActive ? m : null).ToArray();
            return Task.FromResult(result);
        }

        public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default)
        {
            QueryCalls++;
            query.EnsureValid(out var domain, out var schema, out var namePrefix, out var after);
            var matched = tables
                .Where(t => query.IncludeInactive || t.Table.IsActive)
                .Where(t => domain is null || string.Equals(t.Identifier.Domain, domain, StringComparison.OrdinalIgnoreCase))
                .Where(t => schema is null || string.Equals(t.Identifier.Schema, schema, StringComparison.OrdinalIgnoreCase))
                .Where(t => namePrefix is null || t.Identifier.TableName.StartsWith(namePrefix, StringComparison.OrdinalIgnoreCase))
                .OrderBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
                .Take(query.EffectiveLimit)
                .ToList();
            return Task.FromResult(new CatalogTablePage(matched, null));
        }

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) => Task.FromResult(metadata);

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
    }
}
