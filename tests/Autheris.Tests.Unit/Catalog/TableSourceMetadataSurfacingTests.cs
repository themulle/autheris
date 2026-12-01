namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Data;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Catalog;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class TableSourceMetadataSurfacingTests
{
    private static readonly TableIdentifier CrmId = new("crm", "raw", "customers");

    [Fact]
    public void CatalogTablePersistedProjection_DetectsSourceMetadataDiff_AndSerializesCanonicalJson()
    {
        var baseMeta = MakeTableMetadata(
            "Initial CRM description",
            new Dictionary<string, string> { ["zeta"] = "2", ["alpha"] = "1" });
        var sameOrderMeta = MakeTableMetadata(
            "Initial CRM description",
            new Dictionary<string, string> { ["alpha"] = "1", ["zeta"] = "2" });
        var changedDesc = MakeTableMetadata(
            "Changed CRM description",
            new Dictionary<string, string> { ["alpha"] = "1", ["zeta"] = "2" });
        var changedMeta = MakeTableMetadata(
            "Initial CRM description",
            new Dictionary<string, string> { ["alpha"] = "9", ["zeta"] = "2" });

        var pBase = CatalogTablePersistedProjection.From(baseMeta);
        var pSame = CatalogTablePersistedProjection.From(sameOrderMeta);
        var pDesc = CatalogTablePersistedProjection.From(changedDesc);
        var pMeta = CatalogTablePersistedProjection.From(changedMeta);

        CatalogTablePersistedProjection.Compare(pBase, pSame).ChangedPathCount.ShouldBe(0);
        CatalogTablePersistedProjection.Compare(pBase, pDesc).ChangedPathCount.ShouldBeGreaterThan(0);
        CatalogTablePersistedProjection.Compare(pBase, pMeta).ChangedPathCount.ShouldBeGreaterThan(0);

        CatalogTablePersistedProjection.SerializeSourceMeta(baseMeta.Table.SourceMeta)
            .ShouldBe("{\"alpha\":\"1\",\"zeta\":\"2\"}");
        CatalogTablePersistedProjection.SerializeSourceMeta(new Dictionary<string, string>())
            .ShouldBeNull();
        CatalogTablePersistedProjection.SerializeSourceMeta(null)
            .ShouldBeNull();
    }

    [Fact]
    public void CatalogGovernanceRatchet_NonDbtSync_PreservesExistingSourceMetadataWhenOmitted()
    {
        var existing = MakeTableMetadata(
            "Existing shared source documentation",
            new Dictionary<string, string> { ["tier"] = "gold", ["owner"] = "crm-team" });
        var incomingNonDbt = MakeTableMetadata(null, null);

        var merged = CatalogGovernanceRatchet.Merge(incomingNonDbt, existing);

        merged.Table.SourceDescription.ShouldBe("Existing shared source documentation");
        merged.Table.SourceMeta.ShouldNotBeNull();
        merged.Table.SourceMeta!["tier"].ShouldBe("gold");
        merged.Table.SourceMeta["owner"].ShouldBe("crm-team");
    }

    [Fact]
    public void CatalogRowHydrator_ReadTableEntity_HydratesSourceColumnsAndSupportsLegacy20Columns()
    {
        using var fullReader = BuildTableReader(includeSourceColumns: true, "Shared CRM narrative", "{\"tier\":\"gold\",\"owner\":\"team-a\"}");
        fullReader.Read().ShouldBeTrue();
        var fullTable = CatalogRowHydrator.ReadTableEntity(fullReader, NullLogger.Instance);
        fullTable.SourceDescription.ShouldBe("Shared CRM narrative");
        fullTable.SourceMeta.ShouldNotBeNull();
        fullTable.SourceMeta!["tier"].ShouldBe("gold");
        fullTable.SourceMeta["owner"].ShouldBe("team-a");

        using var badJsonReader = BuildTableReader(includeSourceColumns: true, "Desc", "{not-json");
        badJsonReader.Read().ShouldBeTrue();
        var badJsonTable = CatalogRowHydrator.ReadTableEntity(badJsonReader, NullLogger.Instance);
        badJsonTable.SourceDescription.ShouldBe("Desc");
        badJsonTable.SourceMeta.ShouldBeNull();

        using var legacyReader = BuildTableReader(includeSourceColumns: false, null, null);
        legacyReader.Read().ShouldBeTrue();
        var legacyTable = CatalogRowHydrator.ReadTableEntity(legacyReader, NullLogger.Instance);
        legacyTable.SourceDescription.ShouldBeNull();
        legacyTable.SourceMeta.ShouldBeNull();
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void MigrationStep0054_ExistsAndPassesStepSqlLint(string engine)
    {
        var step = SqlMigrationStep.LoadEmbedded(engine).Single(s => s.Version == 54);

        step.Name.ShouldBe("table_source_metadata");
        StepSqlLint.Validate(step.Sql, step.GuardSql, step.Phase3Marker).ShouldBeEmpty();
        step.Sql.ShouldContain("source_description", Case.Insensitive);
        step.Sql.ShouldContain("source_meta_json", Case.Insensitive);
    }

    [Fact]
    public void DiscoveryAccessMapper_SanitizesSourceDescriptionAndStripsReservedSourceMeta()
    {
        var table = MakeTableMetadata(
            "Line one\nLine two\u0007",
            new Dictionary<string, string>
            {
                ["tier"] = "gold\u0007",
                ["rls_filter"] = "tenant_id = 't1'",
                ["owner_email"] = "owner@example.com",
                ["autheris.min_group_size"] = "15",
                ["required_filter_columns"] = "[\"tenant_id\"]"
            });

        var decision = TableAccessDecision.Allowed(
            table.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["id"] = ColumnAccessLevel.Clear },
            hasUnconstrainedColumnAllow: true);

        var mapped = DiscoveryAccessMapper.Map(table, decision, [], false, false, null, language: null, isHidden: false);

        mapped.SourceDescription.ShouldBe("Line one\nLine two");
        mapped.SourceMeta.ShouldNotBeNull();
        mapped.SourceMeta!.Count.ShouldBe(1);
        mapped.SourceMeta["tier"].ShouldBe("gold");

        var detail = CatalogDiscoveryProjection.ToDatasetDetail(mapped, language: null);
        detail.SourceDescription.ShouldBe("Line one\nLine two");
        detail.SourceMeta!["tier"].ShouldBe("gold");

        var onlyReserved = MakeTableMetadata(null, new Dictionary<string, string> { ["owner_email"] = "x@example.com" });
        var mappedEmpty = DiscoveryAccessMapper.Map(onlyReserved, decision, [], false, false, null, language: null, isHidden: false);
        mappedEmpty.SourceMeta.ShouldBeNull();
        var emptyDetailJson = JsonSerializer.Serialize(CatalogDiscoveryProjection.ToDatasetDetail(mappedEmpty, language: null));
        emptyDetailJson.ShouldNotContain("SourceDescription");
        emptyDetailJson.ShouldNotContain("SourceMeta");
    }

    [Fact]
    public async Task CatalogDiscoveryService_GetDatasetDetail_ReturnsSourceMetadataOnBothPaths()
    {
        var table = MakeTableMetadata(
            "CRM canonical customer records",
            new Dictionary<string, string>
            {
                ["cadence"] = "hourly",
                ["owner_email"] = "secret@example.com"
            });

        var principal = DiscoveryTestBuilder.User("S-USER", "tenant-a");
        var ctx = new RequestContext(principal, new TenantId("tenant-a"));
        var repo = new FakeDiscoveryTableRepository();
        repo.Tables.Add(table);
        var consents = new FakeDiscoveryConsentRepository();
        consents.Active.Add(new Consent
        {
            Id = Guid.NewGuid(),
            GranteeSid = new Sid("S-USER"),
            TenantId = new TenantId("tenant-a"),
            TableIdentifier = table.Identifier,
            Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(30),
            ColumnRules = [new ConsentColumnRule { ColumnName = "*", AccessLevel = ColumnAccessLevel.Clear }]
        });
        var gwOpts = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var visibility = CatalogVisibilityTestFactory.Create(repo, consents, gwOpts.Value);
        var discovery = DiscoveryTestBuilder.CreateService(tables: repo, consents: consents, gatewayOptions: gwOpts.Value);

        var withDiscovery = new CatalogDiscoveryService(repo, new FakeAuditWriter(), gwOpts, visibilityService: visibility, discoveryService: discovery);
        var withoutDiscovery = new CatalogDiscoveryService(repo, new FakeAuditWriter(), gwOpts, visibilityService: visibility, discoveryService: null);

        foreach (var service in new[] { withDiscovery, withoutDiscovery })
        {
            var detail = await service.GetDatasetDetailAsync(CrmId, ctx);
            detail.ShouldNotBeNull();
            detail!.SourceDescription.ShouldBe("CRM canonical customer records");
            detail.SourceMeta.ShouldNotBeNull();
            detail.SourceMeta!["cadence"].ShouldBe("hourly");
            detail.SourceMeta.ContainsKey("owner_email").ShouldBeFalse();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CatalogSearch_IndexesRedactedSourceText_MatchesVisibleTables_AndBlocksReservedOrHiddenLeakage()
    {
        var visible = MakeTableMetadata(
            "LedgerSettlement narrative key AKIAIOSFODNN7EXAMPLE end",
            new Dictionary<string, string>
            {
                ["platform_note"] = "BillingReconciliationCluster",
                ["owner_email"] = "secret-steward-token-value@example.com",
                ["rls_filter"] = "confidential_filter_token = 'abc'"
            });
        var hidden = DiscoveryTestBuilder.MakeTable("crm", "hidden_records", hidden: true) with
        {
            Table = DiscoveryTestBuilder.MakeTable("crm", "hidden_records", hidden: true).Table with
            {
                SourceDescription = "SecretHiddenSourcePhrase",
                SourceMeta = new Dictionary<string, string> { ["note"] = "SecretHiddenMetaToken" }
            }
        };

        var (bm25, embedding) = CatalogSearchDocumentBuilder.BuildDocuments(visible);
        bm25.LongDescription.ShouldContain("LedgerSettlement");
        bm25.LongDescription.ShouldContain("BillingReconciliationCluster");
        bm25.LongDescription.ShouldNotContain("AKIAIOSFODNN7EXAMPLE");
        bm25.LongDescription.ShouldNotContain("secret-steward-token-value");
        bm25.LongDescription.ShouldNotContain("confidential_filter_token");
        embedding.ShouldContain("BillingReconciliationCluster");
        embedding.ShouldNotContain("AKIAIOSFODNN7EXAMPLE");
        embedding.ShouldNotContain("secret-steward-token-value");

        var repo = new FakeDiscoveryTableRepository();
        repo.Tables.Add(visible);
        repo.Tables.Add(hidden);
        var discovery = DiscoveryTestBuilder.CreateService(tables: repo);
        var callerPrincipal = DiscoveryTestBuilder.User("S-USER", "tenant-a");
        var caller = DiscoveryTestBuilder.Caller(callerPrincipal);

        var byDesc = await discovery.SearchAsync("LedgerSettlement", new DiscoverySearchOptions(Surface: DiscoverySurface.Search), caller);
        byDesc.ShouldHaveSingleItem().Name.ShouldBe(visible.Identifier.TableName);

        var byMeta = await discovery.SearchAsync("BillingReconciliationCluster", new DiscoverySearchOptions(Surface: DiscoverySurface.Search), caller);
        byMeta.ShouldHaveSingleItem().Name.ShouldBe(visible.Identifier.TableName);

        (await discovery.SearchAsync("secret-steward-token-value", new DiscoverySearchOptions(Surface: DiscoverySurface.Search), caller)).ShouldBeEmpty();
        (await discovery.SearchAsync("confidential_filter_token", new DiscoverySearchOptions(Surface: DiscoverySurface.Search), caller)).ShouldBeEmpty();
        (await discovery.SearchAsync("SecretHiddenSourcePhrase", new DiscoverySearchOptions(Surface: DiscoverySurface.Search), caller)).ShouldBeEmpty();
        (await discovery.SearchAsync("SecretHiddenMetaToken", new DiscoverySearchOptions(Surface: DiscoverySurface.Search), caller)).ShouldBeEmpty();

        var mappedVisible = byDesc.Single();
        DiscoveryVisibleTextMatcher.ContainsQuery(visible, mappedVisible, "BillingReconciliationCluster").ShouldBeTrue();
        DiscoveryVisibleTextMatcher.ContainsQuery(visible, mappedVisible, "secret-steward-token-value").ShouldBeFalse();
        DiscoveryVisibleTextMatcher.MatchesNonHiddenTextTerms(visible, "BillingReconciliationCluster").ShouldBeTrue();
        DiscoveryVisibleTextMatcher.MatchesNonHiddenTextTerms(visible, "confidential_filter_token").ShouldBeFalse();

        var consents = new InMemoryConsentRepository(new Consent
        {
            Id = Guid.NewGuid(),
            GranteeSid = new Sid("S-USER"),
            TenantId = new TenantId("tenant-a"),
            TableIdentifier = visible.Identifier,
            Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(30),
            ColumnRules = [new ConsentColumnRule { ColumnName = "*", AccessLevel = ColumnAccessLevel.Clear }]
        });
        var gwOpts = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var catalogService = new CatalogDiscoveryService(
            repo,
            new FakeAuditWriter(),
            gwOpts,
            visibilityService: CatalogVisibilityTestFactory.Create(repo, consents, gwOpts.Value));
        var fallbackHits = await catalogService.SearchCatalogDetailedAsync(
            new CatalogSearchQuery("BillingReconciliationCluster"),
            new RequestContext(callerPrincipal, new TenantId("tenant-a")));
        fallbackHits.ShouldHaveSingleItem().TableIdentifier.ShouldBe(visible.Identifier);
    }

    private static TableMetadata MakeTableMetadata(
        string? sourceDescription,
        IReadOnlyDictionary<string, string>? sourceMeta) => new()
    {
        Identifier = CrmId,
        OwnerTenantId = "tenant-a",
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = CrmId.Domain,
            SchemaName = CrmId.Schema,
            TableName = CrmId.TableName,
            DisplayName = "Customers",
            Description = "Table description",
            DataSourceType = DataSourceType.Sql,
            IsActive = true,
            SourceDescription = sourceDescription,
            SourceMeta = sourceMeta
        },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
    };

    private static DataTableReader BuildTableReader(bool includeSourceColumns, string? sourceDescription, string? sourceMetaJson)
    {
        var dt = new DataTable();
        dt.Columns.Add("Id", typeof(string));
        dt.Columns.Add("SourceType", typeof(string));
        dt.Columns.Add("SourceName", typeof(string));
        dt.Columns.Add("SchemaName", typeof(string));
        dt.Columns.Add("TableName", typeof(string));
        dt.Columns.Add("DisplayName", typeof(string));
        dt.Columns.Add("IsActive", typeof(int));
        dt.Columns.Add("DataSourceType", typeof(int));
        dt.Columns.Add("HttpEndpointJson", typeof(string));
        dt.Columns.Add("PluginName", typeof(string));
        dt.Columns.Add("Description", typeof(string));
        dt.Columns.Add("LongDescription", typeof(string));
        dt.Columns.Add("DocumentationSource", typeof(string));
        dt.Columns.Add("RequiredFilterColumnsJson", typeof(string));
        dt.Columns.Add("TextsJson", typeof(string));
        dt.Columns.Add("MinGroupSize", typeof(int));
        dt.Columns.Add("NonPersonal", typeof(bool));
        dt.Columns.Add("DbtUniqueId", typeof(string));
        dt.Columns.Add("ObjectKind", typeof(string));
        dt.Columns.Add("MetricViewCountMeasure", typeof(string));
        if (includeSourceColumns)
        {
            dt.Columns.Add("SourceDescription", typeof(string));
            dt.Columns.Add("SourceMetaJson", typeof(string));
        }

        var row = new List<object>
        {
            Guid.NewGuid().ToString(),
            "PostgreSql",
            "crm",
            "raw",
            "customers",
            "Customers",
            1,
            (int)DataSourceType.Sql,
            DBNull.Value,
            DBNull.Value,
            "Table desc",
            DBNull.Value,
            "dbt",
            DBNull.Value,
            DBNull.Value,
            DBNull.Value,
            DBNull.Value,
            "source.proj.crm.customers",
            "table",
            DBNull.Value
        };
        if (includeSourceColumns)
        {
            row.Add((object?)sourceDescription ?? DBNull.Value);
            row.Add((object?)sourceMetaJson ?? DBNull.Value);
        }

        dt.Rows.Add(row.ToArray());
        return dt.CreateDataReader();
    }
}
