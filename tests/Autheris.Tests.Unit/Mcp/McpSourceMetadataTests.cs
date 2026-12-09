namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class McpSourceMetadataTests
{
    private const string Tenant = "tenant-a";
    private const string UserSid = "S-1-MCP-USER";
    private static readonly TableIdentifier CustomersId = new("crm", "public", "customers");

    [Fact]
    public async Task ListDatasets_RemainsLean_WithoutSourceMetadataMembers()
    {
        var table = MakeSourceTable(
            sourceDescription: "CRM source shared narrative across all CRM tables",
            sourceMeta: new Dictionary<string, string> { ["tier"] = "gold", ["owner"] = "crm-team" });
        var catalog = CreateCatalog([table], withDiscovery: true);

        var listed = await catalog.ListDatasetsAsync(Principal());
        var row = listed.Datasets.ShouldHaveSingleItem();
        var json = JsonSerializer.Serialize(row, McpResultJson.Options);

        json.ShouldNotContain("sourceDescription");
        json.ShouldNotContain("sourceMeta");
        json.ShouldNotContain("sourceMetadataNotice");
        json.ShouldNotContain("CRM source shared narrative");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DescribeDataset_FullView_ExposesSourceDescriptionMetaAndNotice_AcrossPaths(bool withDiscovery)
    {
        var table = MakeSourceTable(
            sourceDescription: "Core CRM system records.\nUpdated nightly.",
            sourceMeta: new Dictionary<string, string>
            {
                ["tier"] = "gold",
                ["refresh_cadence"] = "nightly",
                ["owner_email"] = "hidden@example.com",
                ["rls_filter"] = "tenant_id = 't1'",
                ["autheris.min_group_size"] = "10"
            });
        var catalog = CreateCatalog([table], withDiscovery: withDiscovery);

        var desc = await catalog.DescribeDatasetAsync(Principal(), CustomersId.ToString(), language: null, brief: false);

        desc.SourceDescription.ShouldBe("Core CRM system records.\nUpdated nightly.");
        desc.SourceMeta.ShouldNotBeNull();
        desc.SourceMeta!["tier"].ShouldBe("gold");
        desc.SourceMeta["refresh_cadence"].ShouldBe("nightly");
        desc.SourceMeta.ContainsKey("owner_email").ShouldBeFalse();
        desc.SourceMeta.ContainsKey("rls_filter").ShouldBeFalse();
        desc.SourceMeta.ContainsKey("autheris.min_group_size").ShouldBeFalse();
        desc.SourceMetadataNotice.ShouldBe(McpDatasetDescription.SourceMetadataUntrustedNotice);

        var json = JsonSerializer.Serialize(desc, McpResultJson.Options);
        json.ShouldContain("\"sourceDescription\"");
        json.ShouldContain("\"sourceMeta\"");
        json.ShouldContain("\"sourceMetadataNotice\"");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DescribeDataset_BriefView_ExposesSourceDescriptionAndNotice_AndOmitsSourceMeta(bool withDiscovery)
    {
        var table = MakeSourceTable(
            sourceDescription: "Brief shared source narrative",
            sourceMeta: new Dictionary<string, string> { ["tier"] = "gold" });
        var catalog = CreateCatalog([table], withDiscovery: withDiscovery);

        var fullBrief = await catalog.DescribeDatasetAsync(Principal(), CustomersId.ToString(), language: null, brief: true);
        fullBrief.SourceDescription.ShouldBe("Brief shared source narrative");
        fullBrief.SourceMeta.ShouldBeNull();
        fullBrief.SourceMetadataNotice.ShouldBe(McpDatasetDescription.SourceMetadataUntrustedNotice);

        var wire = McpCatalogWire.Brief(fullBrief);
        wire.SourceDescription.ShouldBe("Brief shared source narrative");
        wire.SourceMetadataNotice.ShouldBe(McpDatasetDescription.SourceMetadataUntrustedNotice);

        var wireJson = JsonSerializer.Serialize(wire, McpResultJson.Options);
        wireJson.ShouldContain("\"sourceDescription\"");
        wireJson.ShouldContain("\"sourceMetadataNotice\"");
        wireJson.ShouldNotContain("\"sourceMeta\"");
    }

    [Fact]
    public async Task DescribeDataset_WhenSourceMetadataAbsent_OmitsFieldsAndNoticeFromJson()
    {
        var table = MakeSourceTable(sourceDescription: null, sourceMeta: null);
        var catalog = CreateCatalog([table], withDiscovery: true);

        var desc = await catalog.DescribeDatasetAsync(Principal(), CustomersId.ToString(), language: null, brief: false);
        desc.SourceDescription.ShouldBeNull();
        desc.SourceMeta.ShouldBeNull();
        desc.SourceMetadataNotice.ShouldBeNull();

        var fullJson = JsonSerializer.Serialize(desc, McpResultJson.Options);
        fullJson.ShouldNotContain("sourceDescription");
        fullJson.ShouldNotContain("sourceMeta");
        fullJson.ShouldNotContain("sourceMetadataNotice");

        var briefWire = McpCatalogWire.Brief(desc);
        var briefJson = JsonSerializer.Serialize(briefWire, McpResultJson.Options);
        briefJson.ShouldNotContain("sourceDescription");
        briefJson.ShouldNotContain("sourceMetadataNotice");
    }

    [Fact]
    public void McpCatalogWire_Brief_OmitsNoticeWhenOnlySourceMetaPresent()
    {
        var full = new McpDatasetDescription(
            Id: CustomersId.ToString(),
            DisplayName: "Customers",
            Domain: "crm",
            Schema: "public",
            Table: "customers",
            Description: "Customers",
            LongDescription: null,
            Sensitivity: "NORMAL",
            RequiresApproval: false,
            Columns: [],
            Examples: [])
        {
            SourceDescription = null,
            SourceMeta = new Dictionary<string, string> { ["tier"] = "gold" }
        };

        full.SourceMetadataNotice.ShouldBe(McpDatasetDescription.SourceMetadataUntrustedNotice);
        var brief = McpCatalogWire.Brief(full);
        brief.SourceDescription.ShouldBeNull();
        brief.SourceMetadataNotice.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DescribeDataset_StripsReservedKeysControlCharsAndRejectsDeniedCaller()
    {
        var table = MakeSourceTable(
            sourceDescription: "Safe line 1\nSafe line 2\u0007\u200B",
            sourceMeta: new Dictionary<string, string>
            {
                ["rls_filter"] = "1=1",
                ["owner_email"] = "internal@example.com",
                ["autheris.non_personal"] = "false",
                ["pii"] = "true",
                ["indexes"] = "[{\"columns\":[\"id\"]}]",
                ["domain_owner"] = "data-platform\u0007"
            });

        var catalog = CreateCatalog([table], withDiscovery: true, grantConsent: true);
        var granted = await catalog.DescribeDatasetAsync(Principal(), CustomersId.ToString(), language: null, brief: false);

        granted.SourceDescription.ShouldBe("Safe line 1\nSafe line 2");
        granted.SourceMeta.ShouldNotBeNull();
        granted.SourceMeta!.Count.ShouldBe(1);
        granted.SourceMeta["domain_owner"].ShouldBe("data-platform");

        var hiddenTable = MakeSourceTable(
            sourceDescription: "Hidden source prose",
            sourceMeta: new Dictionary<string, string> { ["tier"] = "secret" });
        hiddenTable = hiddenTable with { Table = hiddenTable.Table with { DiscoveryHidden = true } };
        var hiddenCatalog = CreateCatalog([hiddenTable], withDiscovery: true, grantConsent: true);
        await Should.ThrowAsync<TableNotFoundException>(
            () => hiddenCatalog.DescribeDatasetAsync(Principal(), CustomersId.ToString(), language: null, brief: false));

        var legacyDeniedCatalog = CreateCatalog([table], withDiscovery: false, grantConsent: false);
        await Should.ThrowAsync<TableNotFoundException>(
            () => legacyDeniedCatalog.DescribeDatasetAsync(Principal(), CustomersId.ToString(), language: null, brief: false));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task DescribeDataset_NamesSourceDialectAndConfiguredVersion_FullAndBrief(bool withDiscovery, bool brief)
    {
        var table = MakeSourceTable(sourceDescription: null, sourceMeta: null);
        table = table with { Table = new Table
        {
            Id = table.Table.Id, SourceName = "crm", SchemaName = "public", TableName = "customers", DataSourceType = DataSourceType.Sql,
            SourceType = "SqlServer", IsActive = true
        } };
        var sources = new SqlDataSourceOptions();
        sources.Connections["crm"] = new DataSourceConnectionOptions { Provider = "SqlServer", ConnectionString = "Server=x", SqlServerVersion = "2019" };
        var catalog = CreateCatalog([table], withDiscovery, dataSources: sources);

        var desc = await catalog.DescribeDatasetAsync(Principal(), CustomersId.ToString(), language: null, brief: brief);

        desc.SourceDialect.ShouldBe("sqlserver");
        desc.SourceVersion.ShouldBe("2019");
        var json = brief ? JsonSerializer.Serialize(McpCatalogWire.Brief(desc), McpResultJson.Options) : JsonSerializer.Serialize(desc, McpResultJson.Options);
        json.ShouldContain("\"sourceDialect\":\"sqlserver\"");
        json.ShouldContain("\"sourceVersion\":\"2019\"");
    }

    [Fact]
    public void SourceDialect_OnlyForExecutableSqlTables()
    {
        var sql = MakeSourceTable(null, null);
        McpDatasetCatalog.SourceDialectOf(sql with { Table = new Table { DataSourceType = DataSourceType.Sql, SourceType = "PostgreSql" } }).ShouldBe("postgresql");
        McpDatasetCatalog.SourceDialectOf(sql with { Table = new Table { DataSourceType = DataSourceType.HttpDeclarative, SourceType = "PostgreSql" } }).ShouldBeNull();
        McpDatasetCatalog.SourceDialectOf(sql with { Table = new Table { DataSourceType = DataSourceType.Sql, SourceType = "nonsense" } }).ShouldBeNull();
        McpDatasetCatalog.SourceVersionOf(sql with { Table = new Table { DataSourceType = DataSourceType.Sql, SourceType = "PostgreSql" } }, new GatewayOptions()).ShouldBeNull();
        McpDatasetCatalog.SourceDialectOf(null).ShouldBeNull();
    }

    private static ClaimsPrincipal Principal() => DiscoveryTestBuilder.User(UserSid, Tenant);

    private static TableMetadata MakeSourceTable(
        string? sourceDescription,
        IReadOnlyDictionary<string, string>? sourceMeta) => new()
    {
        Identifier = CustomersId,
        OwnerTenantId = Tenant,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = "crm",
            SchemaName = "public",
            TableName = "customers",
            DisplayName = "Customers",
            Description = "Customers table",
            DataSourceType = DataSourceType.Sql,
            IsActive = true,
            SourceDescription = sourceDescription,
            SourceMeta = sourceMeta
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int", Description = "Primary key" },
            new TableColumn { ColumnName = "segment", DataType = "varchar", Description = "Customer segment" }
        ]
    };

    private static McpDatasetCatalog CreateCatalog(
        TableMetadata[] tables,
        bool withDiscovery,
        bool grantConsent = true,
        SqlDataSourceOptions? dataSources = null)
    {
        var opts = new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options(),
            Mcp = new McpOptions { Enabled = true },
            Catalog = new DataCatalogOptions(),
            DataSources = dataSources ?? new SqlDataSourceOptions()
        };
        var gwOpts = Options.Create(opts);

        var consents = new InMemoryConsentRepository();
        if (grantConsent)
        {
            foreach (var t in tables)
            {
                consents.Add(new Consent
                {
                    Id = Guid.NewGuid(),
                    GranteeSid = new Sid(UserSid),
                    TenantId = new TenantId(Tenant),
                    TableIdentifier = t.Identifier,
                    Effect = ConsentEffect.Allow,
                    ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                    ValidTo = DateTimeOffset.UtcNow.AddDays(30),
                    ColumnRules = [new ConsentColumnRule { ColumnName = "*", AccessLevel = ColumnAccessLevel.Clear }]
                });
            }
        }

        var repo = new InMemoryTableMetadataRepository(tables);
        var visibility = CatalogVisibilityTestFactory.Create(repo, consents, opts);
        var auditRepo = new InMemoryAuditLogRepository();

        IDiscoveryService? discovery = null;
        if (withDiscovery)
        {
            var discoveryRepo = new FakeDiscoveryTableRepository();
            discoveryRepo.Tables.AddRange(tables);
            var pdp = new FakeAccessDecisionPoint(req =>
                grantConsent
                    ? TableAccessDecision.Allowed(
                        req.Object.Identifier,
                        new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
                        {
                            ["id"] = ColumnAccessLevel.Clear,
                            ["segment"] = ColumnAccessLevel.Clear
                        },
                        hasUnconstrainedColumnAllow: true)
                    : TableAccessDecision.Denied(req.Object.Identifier, "Denied"));
            discovery = new DiscoveryService(
                discoveryRepo,
                pdp,
                consents,
                new FakeDiscoveryApprovalRepository(),
                new FakeDiscoveryOwnershipRepository(),
                new FakeDiscoveryArtifactStore(),
                new FakeAuditWriter(),
                gwOpts,
                Options.Create(new CatalogDiscoveryOptions()),
                logger: NullLogger<DiscoveryService>.Instance);
        }

        return new McpDatasetCatalog(
            repo,
            consents,
            new StubGatewayExecutionService(),
            auditRepo,
            options: gwOpts,
            visibilityService: visibility,
            discoveryService: discovery,
            switches: ReadPathSwitches.From(opts));
    }
}
