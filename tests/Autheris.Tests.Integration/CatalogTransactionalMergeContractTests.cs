namespace Autheris.Tests.Integration;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Services;
using Autheris.Modules.Dbt;
using Microsoft.Extensions.Logging.Abstractions;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// The merge of a catalog write with the stored governance state runs inside the locked write transaction: a write built from an earlier
/// read (or from nothing but the declared columns) never deletes, rewrites or relaxes what was stored in between. Without Docker the tests return early.
/// </summary>
public abstract class CatalogTransactionalMergeContractTestsBase
{
    protected abstract bool Available { get; }
    protected abstract IGovernanceRepository Repo { get; }
    protected abstract IClassificationRepository Classifications { get; }
    protected abstract void InvalidateCache();

    private static TableMetadata Declared(TableIdentifier id, CatalogWriteIntent? intent = null, bool active = true) => new()
    {
        Identifier = id,
        Table = new Table
        {
            SourceType = "sql", SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, DisplayName = id.TableName, IsActive = active
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "integer" },
            new TableColumn { ColumnName = "booked", DataType = "date", DisplayName = "Booked on", Role = MetricViewColumnRole.Dimension }
        ],
        WriteIntent = intent ?? CatalogWriteIntent.Preserve
    };

    private async Task<(TableIdentifier Id, string ColumnId)> SeedAsync()
    {
        var id = new TableIdentifier("sales", "dbo", $"tm_{Guid.NewGuid():N}");
        await Repo.UpsertTableMetadataAsync(Declared(id));
        InvalidateCache();
        var stored = await Repo.GetTableMetadataAsync(id);
        return (id, stored!.Columns.Single(c => c.ColumnName == "booked").Id.ToString());
    }

    private Task SetOverrideAsync(string columnId, MaskFunction function, CatalogTextVisibility text) =>
        Classifications.UpsertColumnMaskOverrideAsync(new ColumnMaskOverride
        {
            Scope = ClassificationScopes.Global, TableColumnId = columnId, Code = null, MaskFunction = function,
            ParamsJson = "{}", CatalogText = text, UpdatedBy = "test", UpdatedAt = DateTimeOffset.UtcNow
        });

    private async Task<ColumnMaskOverride> ReadOverrideAsync(string columnId) =>
        (await Classifications.GetColumnMaskOverridesAsync(columnId, ClassificationScopes.Global)).Single(o => o.Code is null);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Upsert_WithoutMasks_KeepsAGlobalMaskOverrideVerbatim()
    {
        if (!Available) return;
        var (id, columnId) = await SeedAsync();
        await SetOverrideAsync(columnId, MaskFunction.TruncateDate, CatalogTextVisibility.Hidden);

        await Repo.UpsertTableMetadataAsync(Declared(id));
        InvalidateCache();

        var stored = await ReadOverrideAsync(columnId);
        stored.MaskFunction.ShouldBe(MaskFunction.TruncateDate);
        stored.CatalogText.ShouldBe(CatalogTextVisibility.Hidden);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Upsert_WithAStricterMask_ReplacesTheMaskAndKeepsTheCatalogText()
    {
        if (!Available) return;
        var (id, columnId) = await SeedAsync();
        await SetOverrideAsync(columnId, MaskFunction.TruncateDate, CatalogTextVisibility.Hidden);

        await Repo.UpsertTableMetadataAsync(Declared(id) with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["booked"] = new MaskingRule { RuleType = "NULLIFY" } }
        });
        InvalidateCache();

        var stored = await ReadOverrideAsync(columnId);
        stored.MaskFunction.ShouldBe(MaskFunction.Nullify);
        stored.CatalogText.ShouldBe(CatalogTextVisibility.Hidden);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Upsert_KeepsAQuarantine_AndTheRequiredFiltersOfTheStoredTable()
    {
        if (!Available) return;
        var (id, _) = await SeedAsync();
        var stored = (await Repo.GetTableMetadataAsync(id))!;
        var quarantined = stored.Table with
        {
            IsActive = false,
            RequiredFilterColumns = ImmutableArray.Create("id"),
            SourceMeta = new Dictionary<string, string> { ["autheris.lifecycle_state"] = "quarantined", [CatalogActivationOrigins.MetaKey] = CatalogActivationOrigins.ProductFreshness }
        };
        await Repo.UpsertTableMetadataAsync(stored with { Table = quarantined, WriteIntent = new CatalogWriteIntent { Mode = CatalogWriteMode.Replace } });
        InvalidateCache();

        await Repo.UpsertTableMetadataAsync(Declared(id, new CatalogWriteIntent { ActivationOrigin = CatalogActivationOrigins.ProductFreshness }));
        InvalidateCache();

        var read = (await Repo.GetTableMetadataAsync(id))!;
        read.Table.IsActive.ShouldBeFalse();
        read.Table.SourceMeta!["autheris.lifecycle_state"].ShouldBe("quarantined");
        read.RequiredFilterColumns.ShouldBe(["id"]);
    }

    [Fact]
    public async Task Upsert_ReactivatesOnlyADeactivationOfTheSameOrigin()
    {
        if (!Available) return;
        var (id, _) = await SeedAsync();
        var stored = (await Repo.GetTableMetadataAsync(id))!;
        var deactivated = stored.Table with
        {
            IsActive = false,
            SourceMeta = new Dictionary<string, string> { [CatalogActivationOrigins.MetaKey] = CatalogActivationOrigins.ProductFreshness }
        };
        await Repo.UpsertTableMetadataAsync(stored with { Table = deactivated });
        InvalidateCache();

        await Repo.UpsertTableMetadataAsync(Declared(id, new CatalogWriteIntent { ActivationOrigin = CatalogActivationOrigins.Sync }));
        InvalidateCache();
        (await Repo.GetTableMetadataAsync(id))!.Table.IsActive.ShouldBeFalse();

        await Repo.UpsertTableMetadataAsync(Declared(id, new CatalogWriteIntent { ActivationOrigin = CatalogActivationOrigins.ProductFreshness }));
        InvalidateCache();
        (await Repo.GetTableMetadataAsync(id))!.Table.IsActive.ShouldBeTrue();
    }

    private const string SemanticManifest = """
    { "semantic_models": [ { "name": "orders_source", "description": "Orders",
        "node_relation": { "relation_name": "analytics.public.orders" },
        "entities": [ { "name": "order_id", "type": "primary" } ],
        "measures": [ { "name": "order_total", "agg": "sum", "expr": "amount" } ],
        "dimensions": [ { "name": "status", "type": "categorical" } ] } ],
      "metrics": [] }
    """;

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticReimport_KeepsTheStoredGovernanceOfTheVirtualTable()
    {
        if (!Available) return;
        var options = Options.Create(new GatewayOptions());
        var service = new DbtSemanticManifestIngestionService(
            new InMemorySemanticCatalog(options), NullLogger<DbtSemanticManifestIngestionService>.Instance, Repo, gatewayOptions: options);
        await service.ParseAndIngestAsync(SemanticManifest);
        var id = SemanticVirtualTables.IdentifierFor("orders_source");
        InvalidateCache();
        var stored = (await Repo.GetTableMetadataAsync(id))!;
        stored.Table.DiscoveryHidden.ShouldBeTrue("a model without an owner is stored as hidden");

        // stored governance: a mask, a classification, a group size and a required filter, then a deactivation by an administrator (no origin marker)
        await Repo.UpsertTableMetadataAsync(stored with
        {
            Table = stored.Table with { MinGroupSize = 20, RequiredFilterColumns = ImmutableArray.Create("status") },
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["status"] = new MaskingRule { RuleType = "REDACT" } },
            ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("status")
        });
        InvalidateCache();
        var governed = (await Repo.GetTableMetadataAsync(id))!;
        await Repo.UpsertTableMetadataAsync(governed with { Table = governed.Table with { IsActive = false } });
        InvalidateCache();

        await service.ParseAndIngestAsync(SemanticManifest);
        InvalidateCache();

        var read = (await Repo.GetTableMetadataAsync(id))!;
        read.Table.IsActive.ShouldBeFalse();
        read.Table.MinGroupSize.ShouldBe(20);
        read.RequiredFilterColumns.ShouldBe(["status"]);
        read.ColumnMaskingRules["status"].RuleType.ShouldBe("REDACT");
        read.ColumnClassifications["status"].ShouldContain(c => c.Code.Equals("PII", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The import and an administrator hide a model independently: neither lifts what the other one set.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticImport_LiftsOnlyItsOwnHide()
    {
        if (!Available) return;
        const string complete = """
        { "semantic_models": [ { "name": "hold_source", "node_relation": { "relation_name": "analytics.public.hold_orders" },
            "config": { "meta": { "product_owner": "S-1-5-21-700-42", "visibility": "public" } },
            "entities": [ { "name": "order_id", "type": "primary" } ], "measures": [ { "name": "hold_total", "agg": "sum", "expr": "amount" } ], "dimensions": [] } ], "metrics": [] }
        """;
        var withoutOwner = complete.Replace("\"product_owner\": \"S-1-5-21-700-42\", ", string.Empty, StringComparison.Ordinal);
        await Repo.UpsertTableMetadataAsync(Declared(new TableIdentifier("analytics", "public", "hold_orders")));
        var options = Options.Create(new GatewayOptions());
        var service = new DbtSemanticManifestIngestionService(
            new InMemorySemanticCatalog(options), NullLogger<DbtSemanticManifestIngestionService>.Instance, Repo, gatewayOptions: options);
        var id = SemanticVirtualTables.IdentifierFor("hold_source");
        var settings = (Autheris.Application.Common.Interfaces.IDatasetSettingsRepository)Repo;
        async Task<bool> HiddenAsync()
        {
            InvalidateCache();
            return (await Repo.GetTableMetadataAsync(id))!.Table.DiscoveryHidden;
        }

        await service.ParseAndIngestAsync(withoutOwner);
        (await HiddenAsync()).ShouldBeTrue();
        await service.ParseAndIngestAsync(complete);
        (await HiddenAsync()).ShouldBeFalse("the reason is gone");

        await service.ParseAndIngestAsync(withoutOwner);
        await settings.SetDatasetDiscoveryAsync(id, true, null, null, new Sid("S-1-5-21-700-1"));
        await service.ParseAndIngestAsync(complete);
        (await HiddenAsync()).ShouldBeTrue("an administrator hid it");
        await settings.SetDatasetDiscoveryAsync(id, false, null, null, new Sid("S-1-5-21-700-1"));
        (await HiddenAsync()).ShouldBeFalse();

        await service.ParseAndIngestAsync(withoutOwner);
        await settings.SetDatasetDiscoveryAsync(id, false, null, null, new Sid("S-1-5-21-700-1"));
        (await HiddenAsync()).ShouldBeTrue("the import still has its reason");
    }

    [Fact]
    public async Task Upsert_ReplacingTheColumns_KeepsTheFieldsOfTheColumnsThatStay()
    {
        if (!Available) return;
        var (id, _) = await SeedAsync();
        var definition = Declared(id) with
        {
            Columns = [new TableColumn { ColumnName = "booked", DataType = "date" }],
            ReplaceColumns = true
        };

        await Repo.UpsertTableMetadataAsync(definition);
        InvalidateCache();

        var read = (await Repo.GetTableMetadataAsync(id))!;
        read.Columns.Select(c => c.ColumnName).ShouldBe(["booked"]);
        read.Columns[0].DisplayName.ShouldBe("Booked on");
        read.Columns[0].Role.ShouldBe(MetricViewColumnRole.Dimension);
    }
}

public sealed class PostgreSqlCatalogTransactionalMergeContractTests : CatalogTransactionalMergeContractTestsBase, IClassFixture<PostgreSqlCatalogTransactionalMergeContractTests.Fixture>
{
    private readonly Fixture _fixture;

    public PostgreSqlCatalogTransactionalMergeContractTests(Fixture fixture) => _fixture = fixture;

    protected override bool Available => _fixture.Available;
    protected override IGovernanceRepository Repo => _fixture.Repository!;
    protected override void InvalidateCache() => _fixture.Repository!.InvalidateMetadataCacheForTesting();
    protected override IClassificationRepository Classifications => _fixture.Classifications!;

    public sealed class Fixture : IAsyncLifetime
    {
        private PostgreSqlTestDatabase? _db;
        public bool Available { get; private set; }
        public PostgreSqlGovernanceRepository? Repository { get; private set; }
        public IClassificationRepository? Classifications { get; private set; }

        public async Task InitializeAsync()
        {
            try
            {
                _db = await PostgreSqlTestDatabase.CreateAsync();
                if (!_db.IsAvailable)
                {
                    return;
                }

                IHostEnvironment env = new TestHostEnvironment("Development");
                var options = Options.Create(new GatewayOptions
                {
                    GovernanceDb = new GovernanceDbOptions { Provider = "PostgreSql", ConnectionString = _db.ConnectionString, SeedDemoData = false }
                });
                Repository = GovernanceStoreFactory.CreatePostgreSql(new FakeEpochValidationService(), options, env);
                Classifications = new GovernanceClassificationRepository(Repository);
                Available = true;
            }
            catch (Exception ex)
            {
                Available = false;
                ContainerStartup.FailIfRequired(ex, "The PostgreSQL test container");
            }
        }

        public async Task DisposeAsync()
        {
            Repository?.Dispose();
            if (_db != null)
            {
                await _db.DisposeAsync();
            }
        }
    }
}

public sealed class SqlServerCatalogTransactionalMergeContractTests : CatalogTransactionalMergeContractTestsBase, IClassFixture<SqlServerCatalogTransactionalMergeContractTests.Fixture>
{
    private readonly Fixture _fixture;

    public SqlServerCatalogTransactionalMergeContractTests(Fixture fixture) => _fixture = fixture;

    protected override bool Available => _fixture.Available;
    protected override IGovernanceRepository Repo => _fixture.Repository!;
    protected override void InvalidateCache() => _fixture.Repository!.InvalidateMetadataCacheForTesting();
    protected override IClassificationRepository Classifications => _fixture.Classifications!;

    public sealed class Fixture : IAsyncLifetime
    {
        private SqlServerTestDatabase? _db;
        public bool Available { get; private set; }
        public SqlServerGovernanceRepository? Repository { get; private set; }
        public IClassificationRepository? Classifications { get; private set; }

        public async Task InitializeAsync()
        {
            _db = await SqlServerTestDatabase.CreateAsync();
            if (!_db.IsAvailable)
            {
                return;
            }

            IHostEnvironment env = new TestHostEnvironment("Development");
            var options = Options.Create(new GatewayOptions
            {
                GovernanceDb = new GovernanceDbOptions { Provider = "SqlServer", ConnectionString = _db.ConnectionString, SeedDemoData = false }
            });
            Repository = GovernanceStoreFactory.CreateSqlServer(new FakeEpochValidationService(), options, env);
            Classifications = new GovernanceClassificationRepository(Repository);
            Available = true;
        }

        public async Task DisposeAsync()
        {
            Repository?.Dispose();
            if (_db != null)
            {
                await _db.DisposeAsync();
            }
        }
    }
}
