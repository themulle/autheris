namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class DbtSemanticModelProductAndMetadataTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    private const string ProductOwnerSid = "S-1-5-21-9001-100";
    private const string DomainOwnerSid = "S-1-5-21-9001-200";

    [Fact]
    public async Task Ingest_WithValidProductOwnerAndVisibility_CreatesSemanticModelDataProductAndNotifiesBaseOwner()
    {
        var harness = new IngestionHarness();
        harness.AddBaseTable("analytics", "public", "orders");

        const string json = """
        {
          "version": "1.12",
          "semantic_models": [
            {
              "name": "orders_cube",
              "label": "Orders Cube",
              "description": "Governed orders semantic model",
              "node_relation": { "relation_name": "analytics.public.orders" },
              "config": {
                "meta": {
                  "product_owner": "S-1-5-21-9001-100",
                  "visibility": "public",
                  "default_class": "INTERNAL"
                }
              },
              "entities": [
                { "name": "order_id", "type": "primary", "label": "Order ID" }
              ],
              "measures": [
                {
                  "name": "gross_amount",
                  "agg": "sum",
                  "expr": "amount",
                  "label": "Gross Amount",
                  "unit": "EUR",
                  "meta": {
                    "group": "Finance/Revenue",
                    "format": { "type": "currency", "currency_code": "EUR", "decimal_places": 2, "abbreviation": "none" }
                  }
                }
              ],
              "dimensions": [
                {
                  "name": "country",
                  "type": "categorical",
                  "label": "Country",
                  "meta": { "group": ["Geography"], "hierarchy": "geo", "level": 1, "synonyms": ["nation"] }
                },
                {
                  "name": "ordered_at",
                  "type": "time",
                  "label": "Order Date",
                  "type_params": { "time_granularity": "day" }
                }
              ]
            }
          ],
          "metrics": [
            {
              "name": "revenue",
              "type": "simple",
              "label": "Total Revenue",
              "description": "Recognized revenue",
              "type_params": { "measure": "gross_amount" },
              "meta": {
                "short_label": "Rev",
                "group": ["Finance", "Top KPIs"],
                "format": { "type": "currency", "currency_code": "EUR", "decimal_places": 2, "abbreviation": "compact" },
                "synonyms": ["sales", "turnover"],
                "filter_text": "Excludes cancelled orders"
              }
            }
          ],
          "saved_queries": [
            {
              "name": "revenue_by_country",
              "label": "Revenue by Country",
              "description": "Monthly revenue sliced by country",
              "query_params": {
                "metrics": ["revenue"],
                "group_by": ["country", "metric_time__month"]
              }
            }
          ]
        }
        """;

        var adminCaller = new ProductCaller(new Sid("importer"), TenantA, IsDataProductAdmin: true);
        var manifest = await harness.Service.ParseAndIngestAsync(json, TenantA, adminCaller);

        (manifest.ImportDiagnostics ?? []).ShouldBeEmpty();
        var product = await harness.Products.GetProductAsync(TenantA, "semantic", "orders_cube");
        product.ShouldNotBeNull();
        product!.Kind.ShouldBe(DataProductKind.SemanticModel);
        product.OwnerGroupSid.ShouldBe(new Sid(ProductOwnerSid));
        product.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        product.DefaultClass.ShouldBe(ProtectionClass.Internal);
        product.BaseObjects.ShouldBe([new TableIdentifier("analytics", "public", "orders")]);

        var virtualId = SemanticVirtualTables.IdentifierFor(TenantA, "orders_cube");
        var vTable = await harness.Tables.GetTableMetadataAsync(virtualId);
        vTable.ShouldNotBeNull();
        vTable!.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.SemanticModel);
        vTable.Table.DiscoveryHidden.ShouldBeFalse();
        vTable.Table.Id.ShouldBe(product.Id);

        harness.Outbox.Events.ShouldContain(e => e.EventType == ProductEventTypes.Created && e.SubjectId == product.Id.ToString("D"));

        var storedMetric = manifest.Metrics.Single();
        storedMetric.ShortLabel.ShouldBe("Rev");
        storedMetric.Group.ShouldBe(["Finance", "Top KPIs"]);
        storedMetric.StructuredFormat.ShouldNotBeNull();
        storedMetric.StructuredFormat!.CurrencyCode.ShouldBe("EUR");
        storedMetric.Synonyms.ShouldBe(["sales", "turnover"]);
        storedMetric.FilterText.ShouldBe("Excludes cancelled orders");
        manifest.SavedQueries.ShouldNotBeNull();
        manifest.SavedQueries!.ShouldHaveSingleItem().Name.ShouldBe("revenue_by_country");
    }

    [Theory]
    [InlineData("all", CatalogVisibilityMode.Open, false)]
    [InlineData("public", CatalogVisibilityMode.Open, false)]
    [InlineData("on_request", CatalogVisibilityMode.OnRequest, false)]
    [InlineData("owner_only", CatalogVisibilityMode.OnRequest, false)]
    [InlineData("internal", CatalogVisibilityMode.OnRequest, false)]
    [InlineData("hidden", CatalogVisibilityMode.OnRequest, true)]
    public async Task Ingest_MapsVisibilityAliasesCorrectly(string rawVisibility, CatalogVisibilityMode expectedMode, bool expectedHidden)
    {
        var harness = new IngestionHarness();
        harness.AddBaseTable("analytics", "public", "orders");

        var json = $$"""
        {
          "version": "1.12",
          "semantic_models": [
            {
              "name": "vis_model",
              "node_relation": { "relation_name": "analytics.public.orders" },
              "config": {
                "meta": {
                  "product_owner": "{{ProductOwnerSid}}",
                  "visibility": "{{rawVisibility}}"
                }
              },
              "entities": [{ "name": "id", "type": "primary" }],
              "measures": [{ "name": "cnt", "agg": "count", "expr": "1" }],
              "dimensions": []
            }
          ],
          "metrics": []
        }
        """;

        var adminCaller = new ProductCaller(new Sid("S-1-5-21-9001-1"), TenantA, IsDataProductAdmin: true);
        var manifest = await harness.Service.ParseAndIngestAsync(json, TenantA, adminCaller);
        (manifest.ImportDiagnostics ?? []).ShouldBeEmpty();

        var product = await harness.Products.GetProductAsync(TenantA, "semantic", "vis_model");
        product.ShouldNotBeNull();
        product!.Visibility.ShouldBe(expectedMode);

        var vTable = await harness.Tables.GetTableMetadataAsync(SemanticVirtualTables.IdentifierFor(TenantA, "vis_model"));
        vTable!.Table.DiscoveryHidden.ShouldBe(expectedHidden);
    }

    [Fact]
    public async Task Ingest_MissingOrMalformedOwnerAndMalformedMeta_FailsClosedAndRecordsStructuredDiagnostics()
    {
        var harness = new IngestionHarness();
        harness.AddBaseTable("analytics", "public", "orders");

        const string json = """
        {
          "version": "1.12",
          "semantic_models": [
            {
              "name": "no_owner_model",
              "node_relation": { "relation_name": "analytics.public.orders" },
              "entities": [{ "name": "id", "type": "primary" }],
              "measures": [{ "name": "total", "agg": "sum", "expr": "amount" }],
              "dimensions": [
                {
                  "name": "region",
                  "type": "categorical",
                  "meta": {
                    "level": 2,
                    "group": "",
                    "synonyms": ["s1","s2","s3","s4","s5","s6","s7","s8","s9","s10","s11"]
                  }
                }
              ]
            },
            {
              "name": "bad_owner_model",
              "node_relation": { "relation_name": "analytics.public.orders" },
              "config": {
                "meta": {
                  "product_owner": "not-a-valid-sid",
                  "visibility": "everybody_in_universe"
                }
              },
              "entities": [{ "name": "id", "type": "primary" }],
              "measures": [],
              "dimensions": []
            }
          ],
          "metrics": [
            {
              "name": "rev",
              "type": "simple",
              "type_params": { "measure": "total" },
              "meta": {
                "format": { "type": "currency", "decimal_places": -3 }
              }
            }
          ]
        }
        """;

        var adminCaller = new ProductCaller(new Sid("S-1-5-21-9001-1"), TenantA, IsDataProductAdmin: true);
        var manifest = await harness.Service.ParseAndIngestAsync(json, TenantA, adminCaller);

        manifest.ImportDiagnostics.ShouldNotBeNull();
        manifest.ImportDiagnostics!.ShouldContain(d => d.Code == "OWNER_MISSING" && d.ModelName == "no_owner_model");
        manifest.ImportDiagnostics!.ShouldContain(d => d.Code == "OWNER_MALFORMED" && d.ModelName == "bad_owner_model");
        manifest.ImportDiagnostics!.ShouldContain(d => d.Code == "VISIBILITY_INVALID" && d.ModelName == "bad_owner_model");
        manifest.ImportDiagnostics!.ShouldContain(d => d.Code == "META_HIERARCHY_MISSING" && d.MemberName == "region");
        manifest.ImportDiagnostics!.ShouldContain(d => d.Code == "META_GROUP_INVALID" && d.MemberName == "region");
        manifest.ImportDiagnostics!.ShouldContain(d => d.Code == "META_SYNONYMS_LIMIT" && d.MemberName == "region");
        manifest.ImportDiagnostics!.ShouldContain(d => d.Code == "META_FORMAT_INVALID" && d.MemberName == "rev");

        (await harness.Products.GetProductAsync(TenantA, "semantic", "no_owner_model")).ShouldBeNull();
        (await harness.Products.GetProductAsync(TenantA, "semantic", "bad_owner_model")).ShouldBeNull();

        var vNoOwner = await harness.Tables.GetTableMetadataAsync(SemanticVirtualTables.IdentifierFor(TenantA, "no_owner_model"));
        vNoOwner!.Table.DiscoveryHidden.ShouldBeTrue();
        var vBadOwner = await harness.Tables.GetTableMetadataAsync(SemanticVirtualTables.IdentifierFor(TenantA, "bad_owner_model"));
        vBadOwner!.Table.DiscoveryHidden.ShouldBeTrue();
    }

    [Fact]
    public void SemanticManifestJson_LegacyManifestWithoutNewFields_DeserializesCleanly()
    {
        const string legacyJson = """
        {
          "version": "1.0",
          "semanticModels": [
            {
              "name": "orders",
              "description": "legacy",
              "nodeRelation": "analytics.public.orders",
              "entities": [{ "name": "order_id", "type": "primary" }],
              "measures": [{ "name": "amt", "aggregation": "sum", "expr": "amount", "description": null }],
              "dimensions": [{ "name": "status", "type": "categorical", "description": null }]
            }
          ],
          "metrics": [
            {
              "name": "m1",
              "type": "simple",
              "description": null,
              "label": "M1",
              "filter": null,
              "typeParams": null,
              "dimensions": ["status"],
              "measures": ["amt"],
              "meta": { "unit": "USD" }
            }
          ]
        }
        """;

        var deserialized = SemanticManifestJson.TryDeserialize(legacyJson);
        deserialized.ShouldNotBeNull();
        deserialized!.SavedQueries.ShouldBeNull();
        deserialized.ImportDiagnostics.ShouldBeNull();
        deserialized.SemanticModels.Single().Dimensions.Single().Hierarchy.ShouldBeNull();
        deserialized.Metrics.Single().StructuredFormat.ShouldBeNull();
    }

    internal sealed class IngestionHarness
    {
        private readonly FakeTableRepo _tables = new();
        private readonly FakeProductRepo _products = new();
        private readonly FakeOutbox _outbox = new();
        private readonly FakeOwnership _ownership = new(new Sid(DomainOwnerSid));

        public InMemorySemanticCatalog Catalog { get; }
        public DbtSemanticManifestIngestionService Service { get; }
        public ITableMetadataRepository Tables => _tables;
        public IDataProductRepository Products => _products;
        public FakeOutbox Outbox => _outbox;

        public IngestionHarness(IReadOnlyDictionary<string, string>? dbtDatabaseMappings = null)
        {
            var opts = new GatewayOptions
            {
                Tenancy = TenancyShape.Multi.Options(),
                Dbt = new DbtOptions
                {
                    DatabaseMappings = dbtDatabaseMappings is null
                        ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                        : new Dictionary<string, string>(dbtDatabaseMappings, StringComparer.OrdinalIgnoreCase)
                }
            };
            Catalog = new InMemorySemanticCatalog(Microsoft.Extensions.Options.Options.Create(opts));
            Service = new DbtSemanticManifestIngestionService(
                Catalog,
                NullLogger<DbtSemanticManifestIngestionService>.Instance,
                _tables,
                gatewayOptions: Microsoft.Extensions.Options.Options.Create(opts),
                productRepository: _products,
                ownershipRepository: _ownership,
                outbox: _outbox,
                timeProvider: new FakeTimeProvider(FixedNow));
        }

        public void AddBaseTable(string domain, string schema, string name, string? ownerTenant = null)
        {
            var id = new TableIdentifier(domain, schema, name);
            _tables.UpsertTableMetadataAsync(new TableMetadata
            {
                Identifier = id,
                OwnerTenantId = ownerTenant ?? TenantA.Value,
                Table = new Table
                {
                    Id = Guid.NewGuid(),
                    SourceName = domain,
                    SchemaName = schema,
                    TableName = name,
                    DisplayName = name,
                    IsActive = true
                },
                Columns =
                [
                    new TableColumn { ColumnName = "order_id", DataType = "varchar" },
                    new TableColumn { ColumnName = "amount", DataType = "decimal" },
                    new TableColumn { ColumnName = "country", DataType = "varchar" },
                    new TableColumn { ColumnName = "ordered_at", DataType = "timestamp" }
                ]
            }).GetAwaiter().GetResult();
        }
    }

    private sealed class FakeTableRepo : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _store = [];

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_store.GetValueOrDefault(table));

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            var id = metadata.Table.Id == Guid.Empty ? Guid.NewGuid() : metadata.Table.Id;
            var stored = metadata with { Table = metadata.Table with { Id = id } };
            _store[metadata.Identifier] = stored;
            return Task.FromResult(stored);
        }

        public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default) =>
            Task.FromResult(new CatalogTablePage(_store.Values.ToList(), NextAfter: null));

        public Task<IReadOnlyList<TableMetadata>> GetActiveTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_store.Values.Where(static t => t.Table.IsActive).ToList());

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_store.Values.Where(static t => t.Table.IsActive).ToList());

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class FakeProductRepo : IDataProductRepository
    {
        private readonly Dictionary<(string Tenant, string Schema, string Name), DataProduct> _byKey = [];
        private readonly Dictionary<(string Tenant, Guid Id), DataProduct> _byId = [];

        public Task<DataProduct?> GetProductAsync(TenantId tenant, string schema, string name, CancellationToken ct = default) =>
            Task.FromResult(_byKey.GetValueOrDefault((tenant.Value!, schema.ToLowerInvariant(), name.ToLowerInvariant())));

        public Task<DataProduct?> GetProductByIdAsync(TenantId tenant, Guid productId, CancellationToken ct = default) =>
            Task.FromResult(_byId.GetValueOrDefault((tenant.Value!, productId)));

        public Task<IReadOnlyList<DataProduct>> ListProductsAsync(TenantId tenant, string? afterKey, int limit, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataProduct>>(_byId.Values.Where(p => p.Tenant == tenant).Take(limit).ToList());

        public Task<IReadOnlyList<DataProduct>> ListScheduledProductsAsync(DataProduct? after, int limit, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataProduct>>([]);

        public Task<ProductWriteOutcome> CreateProductAsync(DataProduct product, DataProductVersion initialVersion, CancellationToken ct = default)
        {
            _byKey[(product.Tenant.Value!, product.Schema.ToLowerInvariant(), product.Name.ToLowerInvariant())] = product;
            _byId[(product.Tenant.Value!, product.Id)] = product;
            return Task.FromResult(new ProductWriteOutcome(ProductWriteStatus.Created, product));
        }

        public Task<ProductWriteOutcome> ReplaceProductAsync(DataProduct updated, int expectedVersion, DataProductVersion? newRevision, CancellationToken ct = default)
        {
            _byKey[(updated.Tenant.Value!, updated.Schema.ToLowerInvariant(), updated.Name.ToLowerInvariant())] = updated;
            _byId[(updated.Tenant.Value!, updated.Id)] = updated;
            return Task.FromResult(new ProductWriteOutcome(ProductWriteStatus.Replaced, updated));
        }

        public Task<IReadOnlyList<DataProductVersion>> GetProductVersionsAsync(TenantId tenant, Guid productId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataProductVersion>>([]);

        public Task<bool> DeleteCreatedProductAsync(TenantId tenant, Guid productId, int version, CancellationToken ct = default) =>
            Task.FromResult(false);

        public Task<bool> RevertReplacedProductAsync(TenantId tenant, DataProduct previous, int currentVersion, int? removeRevisionVersion, CancellationToken ct = default) =>
            Task.FromResult(false);
    }

    internal sealed class FakeOutbox : IConsentEventOutbox
    {
        public List<ConsentEventWrite> Events { get; } = [];
        public Task<long> AppendAsync(ConsentEventWrite entry, System.Data.Common.DbTransaction? transaction = null, CancellationToken ct = default)
        {
            Events.Add(entry);
            return Task.FromResult((long)Events.Count);
        }

        public Task<IReadOnlyList<PendingConsentEventDelivery>> ClaimDeliveriesAsync(int limit, DateTimeOffset now, TimeSpan leaseDuration, string leaseOwner, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<PendingConsentEventDelivery>>([]);

        public Task MarkDeliveredAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset deliveredAt, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task RescheduleDeliveryAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset nextAttemptAt, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task MarkDeadLetteredAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset deadLetteredAt, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task<ConsentEventFeedPage> ReadFeedAsync(TenantId tenantId, long sinceSeq, int pageSize, Guid? externalSystemId = null, DateTimeOffset? retentionCutoff = null, CancellationToken ct = default) =>
            Task.FromResult(new ConsentEventFeedPage([], 0L, false));

        public Task<int> PurgeExpiredEventsAsync(DateTimeOffset olderThan, CancellationToken ct = default) =>
            Task.FromResult(0);
    }

    private sealed class FakeOwnership(Sid approver) : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);
        public Task<IReadOnlyDictionary<TableIdentifier, IReadOnlyList<ContainerOwnerEntry>>> GetDataOwnersForTableMetadataAsync(IReadOnlyCollection<TableMetadata> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, IReadOnlyList<ContainerOwnerEntry>>>(new Dictionary<TableIdentifier, IReadOnlyList<ContainerOwnerEntry>>());
        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            Task.FromResult(false);
        public Task<IReadOnlyList<Sid>> GetAuthorizedApproverSidsForTableAsync(TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Sid>>([approver]);
        public Task<IReadOnlySet<TableIdentifier>> GetOwnedOrDelegatedTablesAsync(Sid actorSid, IReadOnlyCollection<TableIdentifier> tables, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlySet<TableIdentifier>>(new HashSet<TableIdentifier>());
        public Task<string?> GetContainerKeyForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<string?>(null);
        public Task<bool> IsAnyApproverAuthorizedForTableAsync(TableIdentifier table, IReadOnlyCollection<string> ownerSids, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult(false);
    }
}
