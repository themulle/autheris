namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DbtSemanticModelProductSecurityTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    private const string ProductOwnerGroupSid = "S-1-5-21-9001-100";
    private const string OtherOwnerGroupSid = "S-1-5-21-9001-200";
    private const string DbtAdminUserSid = "S-1-5-21-100-200-300-4001";
    private const string GovernanceAdminUserSid = "S-1-5-21-100-200-300-4002";

    private static string BuildManifestJson(string ownerSid, string visibility = "public", string relation = "analytics.public.orders", string metric = "revenue") => $$"""
    {
      "version": "1.12",
      "semantic_models": [
        {
          "name": "orders_cube",
          "description": "Governed orders semantic model",
          "node_relation": { "relation_name": "{{relation}}" },
          "config": {
            "meta": {
              "product_owner": "{{ownerSid}}",
              "visibility": "{{visibility}}",
              "default_class": "INTERNAL"
            }
          },
          "entities": [{ "name": "order_id", "type": "primary" }],
          "measures": [{ "name": "gross_amount", "agg": "sum", "expr": "amount" }],
          "dimensions": [{ "name": "country", "type": "categorical" }]
        }
      ],
      "metrics": [{ "name": "{{metric}}", "type": "simple", "type_params": { "measure": "gross_amount" } }]
    }
    """;

    [Fact]
    public async Task DbtAdminOnly_WithoutOwnership_CannotCreateSemanticProductOrAssignOwner_KeptHidden()
    {
        var harness = new SecurityHarness();
        harness.AddBaseTable("analytics", "public", "orders");

        var dbtOnlyPrincipal = Principal(DbtAdminUserSid, "DbtAdmin");
        var ctx = HttpCtx(dbtOnlyPrincipal, BuildManifestJson(ProductOwnerGroupSid));

        var result = await DbtEndpoints.HandleImportSemanticManifestAsync(
            ctx, new ModuleRequestContext(), harness.Service);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        ctx.Response.Body.Position = 0;
        var responseJson = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        responseJson.ShouldContain("OWNER_NOT_AUTHORIZED");

        (await harness.Products.GetProductAsync(SemanticVirtualTables.Domain, "orders_cube")).ShouldBeNull();
        var vTable = await harness.Tables.GetTableMetadataAsync(SemanticVirtualTables.IdentifierFor("orders_cube"));
        vTable.ShouldNotBeNull();
        vTable!.Table.DiscoveryHidden.ShouldBeTrue();
        harness.Outbox.Events.ShouldBeEmpty();
    }

    [Fact]
    public async Task GovernanceAdmin_And_BaseTableOwner_CanCreateSemanticProduct()
    {
        // 1. GovernanceAdmin succeeds with distinct group SID
        var govHarness = new SecurityHarness();
        govHarness.AddBaseTable("analytics", "public", "orders");

        var govPrincipal = Principal(GovernanceAdminUserSid, "GovernanceAdmin");
        var govCtx = HttpCtx(govPrincipal, BuildManifestJson(ProductOwnerGroupSid));
        var govResult = await DbtEndpoints.HandleImportSemanticManifestAsync(
            govCtx, new ModuleRequestContext(), govHarness.Service);
        await govResult.ExecuteAsync(govCtx);

        govCtx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var govProd = await govHarness.Products.GetProductAsync(SemanticVirtualTables.Domain, "orders_cube");
        govProd.ShouldNotBeNull();
        govProd!.OwnerGroupSid.ShouldBe(new Sid(ProductOwnerGroupSid));
        govProd.Authority.ShouldBe(ProductCreatorAuthority.DataProductAdmin);
        var govVTable = await govHarness.Tables.GetTableMetadataAsync(SemanticVirtualTables.IdentifierFor("orders_cube"));
        govVTable!.Table.DiscoveryHidden.ShouldBeFalse();
        govHarness.Outbox.Events.ShouldNotBeEmpty();

        // 2. DbtAdmin-only who owns all base tables succeeds as BaseOwner
        var ownerHarness = new SecurityHarness(ownedByActor: [new TableIdentifier("analytics", "public", "orders")]);
        ownerHarness.AddBaseTable("analytics", "public", "orders");

        var ownerPrincipal = Principal(DbtAdminUserSid, "DbtAdmin");
        var ownerCtx = HttpCtx(ownerPrincipal, BuildManifestJson(ProductOwnerGroupSid));
        var ownerResult = await DbtEndpoints.HandleImportSemanticManifestAsync(
            ownerCtx, new ModuleRequestContext(), ownerHarness.Service);
        await ownerResult.ExecuteAsync(ownerCtx);

        ownerCtx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var ownerProd = await ownerHarness.Products.GetProductAsync(SemanticVirtualTables.Domain, "orders_cube");
        ownerProd.ShouldNotBeNull();
        ownerProd!.Authority.ShouldBe(ProductCreatorAuthority.BaseOwner);
        ownerProd.OwnerGroupSid.ShouldBe(new Sid(ProductOwnerGroupSid));
    }

    [Fact]
    public async Task OwnerMustDiffer_IsEnforcedOnReImport_AndDbtAdminCannotReOwnExistingProduct()
    {
        var harness = new SecurityHarness();
        harness.AddBaseTable("analytics", "public", "orders");

        var govPrincipal = Principal(GovernanceAdminUserSid, "GovernanceAdmin");
        var createCtx = HttpCtx(govPrincipal, BuildManifestJson(ProductOwnerGroupSid));
        var createResult = await DbtEndpoints.HandleImportSemanticManifestAsync(
            createCtx, new ModuleRequestContext(), harness.Service);
        await createResult.ExecuteAsync(createCtx);

        var created = await harness.Products.GetProductAsync(SemanticVirtualTables.Domain, "orders_cube");
        created.ShouldNotBeNull();

        // GovernanceAdmin attempts to assign themselves as product_owner on re-import -> OWNER_MUST_DIFFER
        var selfOwnCtx = HttpCtx(govPrincipal, BuildManifestJson(GovernanceAdminUserSid));
        var selfOwnResult = await DbtEndpoints.HandleImportSemanticManifestAsync(
            selfOwnCtx, new ModuleRequestContext(), harness.Service);
        await selfOwnResult.ExecuteAsync(selfOwnCtx);

        selfOwnCtx.Response.Body.Position = 0;
        var selfOwnBody = await new StreamReader(selfOwnCtx.Response.Body).ReadToEndAsync();
        selfOwnBody.ShouldContain("OWNER_MUST_DIFFER");

        var afterSelfOwn = await harness.Products.GetProductAsync(SemanticVirtualTables.Domain, "orders_cube");
        afterSelfOwn!.OwnerGroupSid.ShouldBe(new Sid(ProductOwnerGroupSid));
        afterSelfOwn.Version.ShouldBe(created!.Version);

        // Unauthorized DbtAdmin-only attempts to change product_owner -> OWNER_NOT_AUTHORIZED
        var dbtPrincipal = Principal(DbtAdminUserSid, "DbtAdmin");
        var hijackCtx = HttpCtx(dbtPrincipal, BuildManifestJson(OtherOwnerGroupSid));
        var hijackResult = await DbtEndpoints.HandleImportSemanticManifestAsync(
            hijackCtx, new ModuleRequestContext(), harness.Service);
        await hijackResult.ExecuteAsync(hijackCtx);

        hijackCtx.Response.Body.Position = 0;
        var hijackBody = await new StreamReader(hijackCtx.Response.Body).ReadToEndAsync();
        hijackBody.ShouldContain("OWNER_NOT_AUTHORIZED");

        var afterHijack = await harness.Products.GetProductAsync(SemanticVirtualTables.Domain, "orders_cube");
        afterHijack!.OwnerGroupSid.ShouldBe(new Sid(ProductOwnerGroupSid));
        afterHijack.Version.ShouldBe(created.Version);
    }

    /// <summary>The grants on a model were given for its stored base table: an import whose product change is refused leaves model and metrics as they are.</summary>
    [Fact]
    public async Task RefusedModel_KeepsItsStoredDefinitionAndMetrics()
    {
        var harness = new SecurityHarness();
        harness.AddBaseTable("analytics", "public", "orders");
        harness.AddBaseTable("analytics", "public", "salaries");
        async Task<string> ImportAsync(string sid, string role, string manifest)
        {
            var context = HttpCtx(Principal(sid, role), manifest);
            await (await DbtEndpoints.HandleImportSemanticManifestAsync(context, new ModuleRequestContext(), harness.Service)).ExecuteAsync(context);
            context.Response.Body.Position = 0;
            return await new StreamReader(context.Response.Body).ReadToEndAsync();
        }

        await ImportAsync(GovernanceAdminUserSid, "GovernanceAdmin", BuildManifestJson(ProductOwnerGroupSid));
        var stored = await harness.Catalog.GetSemanticModelAsync("orders_cube");

        var refused = await ImportAsync(DbtAdminUserSid, "DbtAdmin", BuildManifestJson(ProductOwnerGroupSid, relation: "analytics.public.salaries", metric: "paid"));

        refused.ShouldContain("OWNER_NOT_AUTHORIZED");
        (await harness.Catalog.GetSemanticModelAsync("orders_cube"))!.NodeRelation.ShouldBe(stored!.NodeRelation);
        (await harness.Catalog.ListMetricsAsync(null)).Select(m => m.Name).ShouldBe(["revenue"]);

        await ImportAsync(GovernanceAdminUserSid, "GovernanceAdmin", BuildManifestJson(ProductOwnerGroupSid, relation: "analytics.public.salaries", metric: "paid"));
        (await harness.Catalog.GetSemanticModelAsync("orders_cube"))!.NodeRelation.ShouldNotBe(stored.NodeRelation);
        (await harness.Catalog.ListMetricsAsync(null)).Select(m => m.Name).ShouldBe(["paid"]);
    }

    private static ClaimsPrincipal Principal(string sid, params string[] roles)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "user"),
            new(ClaimTypes.PrimarySid, sid)
        };
        foreach (var r in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, r));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    private static DefaultHttpContext HttpCtx(ClaimsPrincipal user, string body)
    {
        var ctx = new DefaultHttpContext { User = user };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Response.Body = new MemoryStream();
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        ctx.Request.ContentLength = Encoding.UTF8.GetByteCount(body);
        return ctx;
    }

    private sealed class SecurityHarness
    {
        private readonly InMemoryTableRepo _tables = new();
        private readonly InMemoryProductRepo _products = new();
        private readonly InMemoryOutbox _outbox = new();
        public RecordingOwnership Ownership { get; }
        public InMemorySemanticCatalog Catalog { get; }
        public SemanticCatalogScope Tenancy { get; }
        public DbtSemanticManifestIngestionService Service { get; }
        public ITableMetadataRepository Tables => _tables;
        public IDataProductRepository Products => _products;
        public InMemoryOutbox Outbox => _outbox;

        public SecurityHarness(
            IReadOnlyCollection<TableIdentifier>? ownedByActor = null)
        {
            var opts = new GatewayOptions { };
            var wrappedOpts = Microsoft.Extensions.Options.Options.Create(opts);
            Catalog = new InMemorySemanticCatalog(wrappedOpts);
            Tenancy = SemanticCatalogScope.Instance;
            Ownership = new RecordingOwnership(ownedByActor ?? []);
            var capabilities = new GovernanceCapabilities(productRepository: _products);
            var authority = new ProductAuthorityService(
                Ownership, _products, new FakeTimeProvider(FixedNow), capabilities, tables: _tables);

            Service = new DbtSemanticManifestIngestionService(
                Catalog,
                NullLogger<DbtSemanticManifestIngestionService>.Instance,
                _tables,
                gatewayOptions: wrappedOpts,
                productRepository: _products,
                ownershipRepository: Ownership,
                outbox: _outbox,
                timeProvider: new FakeTimeProvider(FixedNow),
                productAuthority: authority,
                capabilities: capabilities);
        }

        public void AddBaseTable(string domain, string schema, string name)
        {
            var id = new TableIdentifier(domain, schema, name);
            _tables.UpsertTableMetadataAsync(new TableMetadata
            {
                Identifier = id,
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
                    new TableColumn { ColumnName = "country", DataType = "varchar" }
                ]
            }).GetAwaiter().GetResult();
        }
    }

    private sealed class RecordingOwnership(IReadOnlyCollection<TableIdentifier> ownedByActor) : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);
        public Task<IReadOnlyDictionary<TableIdentifier, IReadOnlyList<ContainerOwnerEntry>>> GetDataOwnersForTableMetadataAsync(IReadOnlyCollection<TableMetadata> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, IReadOnlyList<ContainerOwnerEntry>>>(new Dictionary<TableIdentifier, IReadOnlyList<ContainerOwnerEntry>>());
        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            Task.FromResult(false);

        public Task<IReadOnlySet<TableIdentifier>> GetOwnedOrDelegatedTablesAsync(Sid actorSid, IReadOnlyCollection<TableIdentifier> tables, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlySet<TableIdentifier>>(new HashSet<TableIdentifier>(tables.Where(ownedByActor.Contains)));
        public Task<string?> GetContainerKeyForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<string?>(null);
        public Task<bool> IsAnyApproverAuthorizedForTableAsync(TableIdentifier table, IReadOnlyCollection<string> ownerSids, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult(false);
    }

    private sealed class InMemoryTableRepo : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _store = [];
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_store.GetValueOrDefault(table));
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            var stored = Autheris.Tests.Common.Fakes.StoredStateMerge.Apply(metadata, _store.GetValueOrDefault(metadata.Identifier));
            _store[metadata.Identifier] = stored;
            return Task.FromResult(stored);
        }
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_store.Values.Where(static t => t.Table.IsActive).ToList());
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class InMemoryProductRepo : IDataProductRepository
    {
        private readonly Dictionary<(string Schema, string Name), DataProduct> _byKey = [];
        private readonly Dictionary<Guid, DataProduct> _byId = [];

        public Task<DataProduct?> GetProductAsync(string schema, string name, CancellationToken ct = default) =>
            Task.FromResult(_byKey.GetValueOrDefault((schema.ToLowerInvariant(), name.ToLowerInvariant())));
        public Task<DataProduct?> GetProductByIdAsync(Guid productId, CancellationToken ct = default) =>
            Task.FromResult(_byId.GetValueOrDefault(productId));
        public Task<IReadOnlyList<DataProduct>> ListProductsAsync(string? afterKey, int limit, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataProduct>>(_byId.Values.Take(limit).ToList());
        public Task<IReadOnlyList<DataProduct>> ListScheduledProductsAsync(DataProduct? after, int limit, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataProduct>>([]);
        public Task<ProductWriteOutcome> CreateProductAsync(DataProduct product, DataProductVersion initialVersion, CancellationToken ct = default)
        {
            _byKey[(product.Schema.ToLowerInvariant(), product.Name.ToLowerInvariant())] = product;
            _byId[product.Id] = product;
            return Task.FromResult(new ProductWriteOutcome(ProductWriteStatus.Created, product));
        }
        public Task<ProductWriteOutcome> ReplaceProductAsync(DataProduct updated, int expectedVersion, DataProductVersion? newRevision, CancellationToken ct = default)
        {
            _byKey[(updated.Schema.ToLowerInvariant(), updated.Name.ToLowerInvariant())] = updated;
            _byId[updated.Id] = updated;
            return Task.FromResult(new ProductWriteOutcome(ProductWriteStatus.Replaced, updated));
        }
        public Task<IReadOnlyList<DataProductVersion>> GetProductVersionsAsync(Guid productId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<DataProductVersion>>([]);
        public Task<bool> DeleteCreatedProductAsync(Guid productId, int version, CancellationToken ct = default) =>
            Task.FromResult(false);
        public Task<bool> RevertReplacedProductAsync(DataProduct previous, int currentVersion, int? removeRevisionVersion, CancellationToken ct = default) =>
            Task.FromResult(false);
    }

    private sealed class InMemoryOutbox : IConsentEventOutbox
    {
        public List<ConsentEventWrite> Events { get; } = [];
        public Task<long> AppendAsync(ConsentEventWrite entry, System.Data.Common.DbTransaction? transaction = null, CancellationToken ct = default)
        {
            Events.Add(entry);
            return Task.FromResult((long)Events.Count);
        }
        public Task<IReadOnlyList<PendingConsentEventDelivery>> ClaimDeliveriesAsync(int limit, DateTimeOffset now, TimeSpan leaseDuration, string leaseOwner, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<PendingConsentEventDelivery>>([]);
        public Task MarkDeliveredAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset deliveredAt, CancellationToken ct = default) => Task.CompletedTask;
        public Task RescheduleDeliveryAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset nextAttemptAt, CancellationToken ct = default) => Task.CompletedTask;
        public Task MarkDeadLetteredAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset deadLetteredAt, CancellationToken ct = default) => Task.CompletedTask;
        public Task<ConsentEventFeedPage> ReadFeedAsync(long sinceSeq, int pageSize, Guid? externalSystemId = null, DateTimeOffset? retentionCutoff = null, CancellationToken ct = default) =>
            Task.FromResult(new ConsentEventFeedPage([], 0L, false));
        public Task<int> PurgeExpiredEventsAsync(DateTimeOffset olderThan, CancellationToken ct = default) => Task.FromResult(0);
    }
}
