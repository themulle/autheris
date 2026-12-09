namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Products;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed partial class ProcedureProductCatalogTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly Sid ProductOwnerGroup = new("S-1-5-21-900-100-512");
    private static readonly Sid DomainOwnerGroup = new("S-1-5-21-900-100-513");
    private static readonly Sid GovAdminSid = new("S-1-5-21-900-100-99");
    private static readonly Sid RegularUserSid = new("S-1-5-21-900-100-42");
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private static ProcedureDefinition MakeProcDefinition(string schema = "sales", string name = "get_orders") =>
        new(
            Name: name,
            Summary: "Returns customer orders",
            ProcedureName: "dbo.usp_GetOrders",
            Mode: ProcedureMode.Read,
            DataSource: "erp",
            Parameters:
            [
                new ProcedureParameter("customer_id", "int", typeof(int), IsRequired: true, Description: "Customer ID"),
                new ProcedureParameter("max_rows", "int", typeof(int), IsRequired: false, Description: "Optional row cap")
            ],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: "dbo.orders",
            ClearedResultColumns: ["note"],
            RequiredRoles: [],
            TimeoutSeconds: 30,
            DeclaredOutputs: ["order_id", "email", "note"])
        {
            Description = "Governed procedure returning customer orders.",
            ProductSchema = schema,
            ProductOwner = ProductOwnerGroup.Value,
            DeclaredOutputTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_id"] = "int",
                ["email"] = "varchar(255)"
            }
        };

    private static DataProduct MakeProcedureProduct(
        string schema = "sales",
        string name = "get_orders",
        DataProductStatus status = DataProductStatus.Active,
        CatalogVisibilityMode visibility = CatalogVisibilityMode.OnRequest) =>
        new(
            Id: Guid.NewGuid(),
            Tenant: TenantA,
            Schema: schema,
            Name: name,
            Kind: DataProductKind.Procedure,
            Definition: "erp.dbo.usp_GetOrders",
            DefinitionHash: "hash-1",
            BaseObjects: [new TableIdentifier("erp", "dbo", "usp_GetOrders")],
            Columns: [],
            CreatedBy: GovAdminSid,
            Authority: ProductCreatorAuthority.DataProductAdmin,
            Status: status,
            ManagedBy: "Git",
            Load: LoadSettings.Default,
            Limits: ProductLimits.Default,
            Description: "Governed procedure product for orders.",
            OwnerGroupSid: ProductOwnerGroup,
            Visibility: visibility);

    private static ClaimsPrincipal MakeUser(Sid sid, params string[] roles)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid.Value),
            new("tenant_id", TenantA.Value)
        };
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        return Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(
            new ClaimsPrincipal(new ClaimsIdentity(claims, "test")));
    }

    private sealed class FakeProcedureCatalog(IReadOnlyList<RegisteredProcedure> entries) : IProcedureCatalog
    {
        public Task<IReadOnlyList<RegisteredProcedure>> ListVisibleAsync(ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
            Task.FromResult(entries);

        public Task<RegisteredProcedure?> FindVisibleAsync(string name, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
            Task.FromResult(entries.FirstOrDefault(e => string.Equals(e.Definition.Name, name, StringComparison.OrdinalIgnoreCase)));
    }

    private sealed class NoopWorkflowConfigRepo : IConsentWorkflowConfigRepository
    {
        public Task<ConsentWorkflowRoute?> ResolveWorkflowRouteAsync(TenantId tenantId, TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<ConsentWorkflowRoute?>(null);
        public Task<ExternalWorkflowSystem?> GetExternalWorkflowSystemAsync(TenantId tenantId, Guid systemId, CancellationToken ct = default) =>
            Task.FromResult<ExternalWorkflowSystem?>(null);
    }

    private sealed class NoopCatalogChangeStore : ICatalogChangeStore
    {
        public Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<string, CatalogObjectVersionRow>>(new Dictionary<string, CatalogObjectVersionRow>());
        public Task<long> ApplyVersionChangesAsync(TenantId tenantId, IReadOnlyList<CatalogVersionUpsert> upserts, DateTimeOffset changedAt, CancellationToken ct = default) =>
            Task.FromResult(0L);
        public Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(TenantId tenantId, long sinceSeq, int limit, CancellationToken ct = default) =>
            Task.FromResult(new CatalogChangesFeedResult([], 0));
        public Task<IReadOnlyList<TenantId>> ListKnownTenantIdsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TenantId>>([]);
    }

    private sealed class StaticCatalogVersionProvider : ICatalogVersionProvider
    {
        public ValueTask<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) => ValueTask.FromResult(new CatalogVersion(1, 1));
        public Task<string> GetVersionAsync(CancellationToken ct = default) => Task.FromResult("1:1");
    }

    private sealed class EmptyVisibilityGrantRepo : ICatalogVisibilityGrantRepository
    {
        public Task<CatalogVisibilityGrant> CreateAsync(CatalogVisibilityGrant grant, System.Data.Common.DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(grant);
        public Task<CatalogVisibilityGrant?> GetByIdAsync(TenantId tenantId, Guid grantId, CancellationToken ct = default) => Task.FromResult<CatalogVisibilityGrant?>(null);
        public Task<bool> RevokeAsync(TenantId tenantId, Guid grantId, Sid revokedBySid, string reason, DateTimeOffset revokedAt, System.Data.Common.DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(false);
        public Task<int> RevokeAllForSubjectAsync(TenantId tenantId, IReadOnlyCollection<Sid> subjects, Sid revokedBySid, string reason, DateTimeOffset revokedAt, System.Data.Common.DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(0);
        public Task<IReadOnlyList<CatalogVisibilityGrant>> ListActiveForSubjectsAsync(TenantId tenantId, IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<CatalogVisibilityGrant>>([]);
        public Task<IReadOnlyList<CatalogVisibilityGrant>> ListByContainerAsync(TenantId tenantId, ContainerKind containerKind, Guid containerId, bool includeInactive = false, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<CatalogVisibilityGrant>>([]);
    }

    private sealed class StubCapabilities(Sid govAdmin) : IGovernanceCapabilities
    {
        public bool IsGovernance(ClaimsPrincipal? principal, TenantId tenant) =>
            principal?.GetUserSid() is { } sid && sid == govAdmin;
        public bool IsItAdmin(ClaimsPrincipal? principal, TenantId tenant) => false;
        public ValueTask<bool> IsOwnerMemberAsync(SecurityPrincipalContext caller, ContainerRef container, CancellationToken ct = default) =>
            ValueTask.FromResult(false);
        public ValueTask<bool> CanClassifyAsync(SecurityPrincipalContext caller, ContainerRef container, TenantId tenant, CancellationToken ct = default) =>
            ValueTask.FromResult(IsGovernance(caller.Principal, tenant));
        public bool CanEditPolicy(ClaimsPrincipal? principal, TenantId objectTenant) => IsGovernance(principal, objectTenant);
    }

    private sealed class CapturingConsentRequestService : IConsentRequestService
    {
        public List<ConsentRequestSubmission> Submissions { get; } = [];

        public Task<SubmitConsentRequestResult> SubmitAsync(ConsentRequestSubmission submission, CancellationToken ct = default)
        {
            Submissions.Add(submission);
            return Task.FromResult(new SubmitConsentRequestResult { RequestId = Guid.NewGuid(), Status = "PENDING", Message = "ok" });
        }

        public Task<bool> WithdrawAsync(Guid requestId, ClaimsPrincipal principal, CancellationToken ct = default) => Task.FromResult(false);
    }

    private sealed class NoopExecutionService : IGatewayExecutionService
    {
        public Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)> ExecuteTableQueryAsync(ClaimsPrincipal? principal, TableIdentifier table, int? first = null, int? after = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)> ExecuteTableQueryAsync(ClaimsPrincipal? principal, TableIdentifier table, int? first, int? after, IReadOnlyDictionary<string, object?>? queryArguments, IReadOnlyList<string>? requestedFields = null, IReadOnlyDictionary<string, string[]>? requestHeaders = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<TableAccessDecision> CheckTableAccessAsync(ClaimsPrincipal? principal, TableIdentifier table, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private static FakeDiscoveryTableRepository MakeTables(params TableMetadata[] items)
    {
        var repo = new FakeDiscoveryTableRepository();
        repo.Tables.AddRange(items);
        return repo;
    }

    private sealed class InMemoryDomainRepo : IGovernanceDomainRepository, IGovernanceEpochStore
    {
        private readonly Dictionary<(TenantId, Guid), GovernanceDomain> _domains = [];
        private readonly Dictionary<(TenantId, Guid), Guid> _tableToDomain = [];

        public Task<long> GetEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<long> BumpEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(2L);

        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(TenantId tenant, int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>(_domains.Values.Where(d => d.Tenant == tenant).Skip(offset).Take(limit).ToList());

        public Task<GovernanceDomain?> GetAsync(TenantId tenant, Guid domainId, CancellationToken ct = default) =>
            Task.FromResult(_domains.GetValueOrDefault((tenant, domainId)));

        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default)
        {
            var stored = domain with { Version = expectedVersion + 1 };
            _domains[(domain.Tenant, domain.Id)] = stored;
            return Task.FromResult(new GovernanceDomainUpsertResult(expectedVersion == 0 ? GovernanceDomainWriteStatus.Created : GovernanceDomainWriteStatus.Updated, stored));
        }

        public Task<bool> DeleteAsync(TenantId tenant, Guid domainId, int expectedVersion, CancellationToken ct = default) =>
            Task.FromResult(_domains.Remove((tenant, domainId)));

        public Task<GovernanceDomain> EnsureUnassignedAsync(TenantId tenant, CancellationToken ct = default)
        {
            if (!_domains.TryGetValue((tenant, Guid.Empty), out var d))
            {
                d = new GovernanceDomain(Guid.Empty, tenant, "Unassigned", null, null, null, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, true, 1, Now, Now);
                _domains[(tenant, Guid.Empty)] = d;
            }

            return Task.FromResult(d);
        }

        public Task AssignTablesAsync(TenantId tenant, Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default)
        {
            foreach (var tableId in tableIds)
            {
                _tableToDomain[(tenant, tableId)] = domainId;
            }

            return Task.CompletedTask;
        }

        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(TenantId tenant, Guid tableId, CancellationToken ct = default) =>
            Task.FromResult<(ObjectProtection?, IReadOnlyDictionary<string, ObjectProtection>)>((null, new Dictionary<string, ObjectProtection>()));

        public Task SetProtectionAsync(TenantId tenant, Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task SetTableProtectionAsync(TenantId tenant, Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task<ContainerDefaults> GetContainerForTableAsync(TenantId tenant, Guid tableId, CancellationToken ct = default)
        {
            if (_tableToDomain.TryGetValue((tenant, tableId), out var domainId) &&
                _domains.TryGetValue((tenant, domainId), out var domain))
            {
                return Task.FromResult(new ContainerDefaults(
                    new ContainerRef(ContainerKind.Domain, domain.Id),
                    domain.OwnerGroupSid,
                    domain.DefaultClass,
                    domain.Visibility,
                    IsValid: !domain.IsSystemUnassigned));
            }

            return Task.FromResult(ContainerDefaults.Unassigned);
        }
    }

    [Fact]
    public void ProductCatalogProjector_ProcedureProduct_ProjectsAsProcedureWithOutputsAndNoSamples()
    {
        var procDef = MakeProcDefinition();
        var procProduct = MakeProcedureProduct();

        var projected = ProductCatalogProjector.Project(procProduct, loadedAt: null, Now, procDef);

        projected.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.Procedure);
        projected.Table.SamplesDisabled.ShouldBeTrue();
        projected.Table.IsActive.ShouldBeTrue();
        projected.Table.Description.ShouldBe(procProduct.Description);
        projected.Columns.Select(static c => (c.ColumnName, c.DataType)).ShouldBe(
        [
            ("order_id", "int"),
            ("email", "varchar(255)"),
            ("note", "unknown")
        ]);
        projected.ColumnClassifications.Keys.ShouldContain("order_id");
        projected.ColumnClassifications.Keys.ShouldContain("email");
        projected.ColumnClassifications.Keys.ShouldContain("note");

        var viewProduct = procProduct with { Kind = DataProductKind.View };
        var viewProjected = ProductCatalogProjector.Project(viewProduct, loadedAt: null, Now);
        viewProjected.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.Table);
        viewProjected.Table.SamplesDisabled.ShouldBeFalse();
    }

    [Fact]
    public async Task ExternalCatalog_ProcedureProduct_ListsWithKindProcedureSignatureAndFacets()
    {
        var procDef = MakeProcDefinition();
        var procProduct = MakeProcedureProduct(visibility: CatalogVisibilityMode.Open);
        var procMeta = ProductCatalogProjector.Project(procProduct, null, Now, procDef);
        var tableMeta = DiscoveryTestBuilder.MakeTable("sales", "orders", ownerTenantId: TenantA.Value);

        var originMeta = DiscoveryTestBuilder.MakeTable("erp", "usp_GetOrders", ownerTenantId: TenantA.Value);
        var referencedMeta = DiscoveryTestBuilder.MakeTable("erp", "orders", ownerTenantId: TenantA.Value);
        var tables = MakeTables(procMeta, tableMeta, originMeta, referencedMeta);

        var registry = new InMemoryProcedureRegistry();
        registry.Register(procDef);
        registry.MarkActive(procDef.Name, new ProcedureValidationResult(true, [], ["order_id", "email", "note"], ["dbo.orders"], new Dictionary<string, string>()));
        var registeredProc = registry.GetAll().Single();
        var procCatalog = new FakeProcedureCatalog([registeredProc]);

        var ownership = new FakeDiscoveryOwnershipRepository();
        ownership.Owners[procMeta.Identifier] =
        [
            new ContainerOwnerEntry { AdSid = ProductOwnerGroup, DisplayName = "Orders Product Team", Email = "orders-owner@example.com", IsActive = true }
        ];

        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.DenyAll(),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            ownership,
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            gatewayOptions,
            Options.Create(new CatalogDiscoveryOptions()),
            procedureCatalog: procCatalog,
            procedureRegistry: registry);

        var reader = new ExternalCatalogReader(
            tables,
            discovery,
            new FakeDiscoveryConsentRepository(),
            ownership,
            new NoopWorkflowConfigRepo(),
            new NoopCatalogChangeStore(),
            gatewayOptions,
            procedureRegistry: registry,
            environment: new Autheris.Tests.Common.TestHostEnvironment());

        var caller = MakeUser(RegularUserSid);

        // List all objects: procedure product is returned with kind=procedure, parameters, outputs, owner, callerState=none, no samples.
        var listResult = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery());
        listResult.IsSuccess.ShouldBeTrue();
        var procItems = listResult.Value!.Items.Where(static i => i.Kind == "PROCEDURE").ToList();
        procItems.Count.ShouldBe(1);
        var item = procItems[0];
        item.ObjectId.ShouldBe(procMeta.Identifier.ToString());
        item.Description.ShouldBe(procProduct.Description);
        item.Owners.Select(static o => o.DisplayName).ShouldContain("Orders Product Team");
        item.SamplesAvailable.ShouldBeFalse();
        item.CallerState.ShouldNotBeNull();
        item.CallerState!.Access.ShouldBe("NONE");
        item.Columns.ShouldBeEmpty();
        item.Parameters.ShouldNotBeNull();
        item.Parameters!.Select(static p => (p.Name, p.Type, p.Required)).ShouldBe(
        [
            ("customer_id", "int", true),
            ("max_rows", "int", false)
        ]);
        item.Outputs.ShouldNotBeNull();
        item.Outputs!.Select(static o => (o.Name, o.Type)).ShouldBe(
        [
            ("order_id", "int"),
            ("email", "varchar(255)"),
            ("note", "unknown")
        ]);

        // Filter kind=procedure returns only the procedure product; kind=table excludes it.
        var onlyProcs = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Kind: "PROCEDURE"));
        onlyProcs.IsSuccess.ShouldBeTrue();
        onlyProcs.Value!.Items.Select(static i => i.ObjectId).ShouldBe([procMeta.Identifier.ToString()]);

        var onlyTables = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Kind: "TABLE"));
        onlyTables.IsSuccess.ShouldBeTrue();
        onlyTables.Value!.Items.Select(static i => i.ObjectId).OrderBy(static x => x).ShouldBe(
            new[] { tableMeta.Identifier.ToString(), originMeta.Identifier.ToString(), referencedMeta.Identifier.ToString() }.OrderBy(static x => x).ToArray());

        // Facets group the procedure product under its origin domain and schema.
        var facets = await reader.GetFacetsAsync(caller, TenantA);
        facets.IsSuccess.ShouldBeTrue();
        facets.Value!.TotalCount.ShouldBe(4);
        facets.Value.Domains.ShouldContain(d => d.Domain == "erp" && d.Count == 3 && d.Schemas.Any(s => s.Schema == "dbo" && s.Count == 3));
        facets.Value.Domains.ShouldNotContain(d => d.Domain == ProductSource.Name);

        item.Origin.ShouldBe(new ExternalCatalogOriginDto("erp", "dbo", "usp_GetOrders"));
        item.Origins.ShouldBeNull();
        item.ReferencedTables.ShouldBe(["dbo.orders"]);

        // Single object GET returns the same procedure product metadata.
        var single = await reader.GetObjectAsync(caller, TenantA, procMeta.Identifier.ToString());
        single.IsSuccess.ShouldBeTrue();
        single.Value!.Kind.ShouldBe("PROCEDURE");
        single.Value.Parameters!.Count.ShouldBe(2);
        single.Value.Outputs!.Count.ShouldBe(3);
        single.Value.SamplesAvailable.ShouldBeFalse();
        single.Value.Origin.ShouldBe(new ExternalCatalogOriginDto("erp", "dbo", "usp_GetOrders"));
        single.Value.ReferencedTables.ShouldBe(["dbo.orders"]);

        // DiscoveryService.ListAsync does not duplicate the procedure product via DiscoveryProcedureResolver.
        var page = await discovery.ListAsync(new DiscoveryQuery(Surface: DiscoverySurface.Rest), DiscoveryTestBuilder.Caller(caller));
        page.Items.Count(static o => o.Kind == DiscoveryObjectKind.Procedure).ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProcedureProduct_AssignedToOpenGovernanceDomain_IsVisibleWithoutGrant_AndRoutesApprovalToProductOwner()
    {
        var procDef = MakeProcDefinition();
        var procProduct = MakeProcedureProduct(visibility: CatalogVisibilityMode.OnRequest);
        var procMeta = ProductCatalogProjector.Project(procProduct, null, Now, procDef);

        var tables = MakeTables(procMeta);

        var products = new InMemoryDataProductRepository();
        await products.CreateProductAsync(
            procProduct,
            new DataProductVersion(procProduct.Id, 1, procProduct.DefinitionHash, procProduct.Definition, GovAdminSid, procProduct.Authority, Now));

        var domainsRepo = new InMemoryDomainRepo();
        var capabilities = new StubCapabilities(GovAdminSid);
        var domainService = new GovernanceDomainService(
            domainsRepo,
            tables,
            new FakeDiscoveryConsentRepository(),
            new FakeAuditWriter(),
            capabilities,
            products: products);

        var govAdminPrincipal = MakeUser(GovAdminSid, "DataGovernance");
        var govAdminCtx = SecurityPrincipalContext.FromPrincipal(govAdminPrincipal, TenantA);

        // Create an Open governance domain with a different owner group than the product.
        var created = await domainService.CreateDomainAsync(
            govAdminCtx,
            TenantA,
            new CreateGovernanceDomainInput(
                Name: "Sales Analytics",
                Description: "Open sales domain",
                OwnerGroupSid: DomainOwnerGroup.Value,
                DefaultClass: ProtectionClass.Internal,
                Visibility: CatalogVisibilityMode.Open));
        created.Status.ShouldBe(DomainServiceStatus.Created);
        var domain = created.Value!;

        // Assign the procedure product to the governance domain like any table.
        var assigned = await domainService.AssignTablesAsync(
            govAdminCtx,
            TenantA,
            domain.Id,
            tableIds: null,
            datasets: [procMeta.Identifier.ToString()]);
        assigned.Status.ShouldBe(DomainServiceStatus.Ok);
        assigned.Value.ShouldBe(1);

        using var epochProvider = new GovernanceEpochProvider(domainsRepo, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
        using var protectionProvider = new ProtectionSnapshotProvider(
            tables,
            domainsRepo,
            epochProvider,
            new StaticCatalogVersionProvider(),
            productRepository: products);

        var effective = await protectionProvider.GetAsync(TenantA, procMeta.Identifier);
        effective.Container.ShouldBe(new ContainerRef(ContainerKind.DataProduct, procProduct.Id));
        effective.OwnerGroupSid.ShouldBe(ProductOwnerGroup);
        effective.AssignedDomain.ShouldBe(new ContainerRef(ContainerKind.Domain, domain.Id));

        using var containerVisibility = new ContainerVisibilitySnapshotProvider(
            domainsRepo,
            new EmptyVisibilityGrantRepo(),
            new FakeDiscoveryConsentRepository(),
            capabilities,
            epochProvider,
            products: products);

        var registry = new InMemoryProcedureRegistry();
        registry.Register(procDef);

        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.DenyAll(),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            gatewayOptions,
            Options.Create(new CatalogDiscoveryOptions()),
            protectionProvider: protectionProvider,
            containerVisibility: containerVisibility,
            procedureRegistry: registry);

        var regularUser = MakeUser(RegularUserSid);
        var regularCaller = DiscoveryTestBuilder.Caller(regularUser);

        // Regular user with no grant sees the procedure product because its assigned domain is Open.
        var discovered = await discovery.GetAsync(procMeta.Identifier, regularCaller);
        discovered.ShouldNotBeNull();
        discovered!.Kind.ShouldBe(DiscoveryObjectKind.Procedure);
        discovered.Access.ShouldBe(DiscoveryAccessState.None);
        discovered.SamplesAvailable.ShouldBeFalse();
        discovered.Parameters!.Count.ShouldBe(2);
        discovered.Outputs!.Count.ShouldBe(3);

        // Approval routing still goes to the product owner (not the domain owner) and preserves separation of duties.
        var approverResolver = new ApproverResolver(
            protectionSnapshotProvider: protectionProvider,
            domainRepository: domainsRepo,
            productRepository: products,
            metadataRepository: tables);

        var route = await approverResolver.ResolveAsync(
            TenantA,
            ConsentRequestKind.Data,
            new PermissionTarget(Table: procMeta.Identifier),
            requester: RegularUserSid,
            granteeRef: RegularUserSid.Value);
        route.OwnerGroupSid.ShouldBe(ProductOwnerGroup);
        route.Container.ShouldBe(new ContainerRef(ContainerKind.DataProduct, procProduct.Id));
        route.A7GovernanceFallback.ShouldBeFalse();

        // Separation of duties: if the requester is the product owner group itself, A7 governance fallback triggers.
        var selfRoute = await approverResolver.ResolveAsync(
            TenantA,
            ConsentRequestKind.Data,
            new PermissionTarget(Table: procMeta.Identifier),
            requester: ProductOwnerGroup,
            granteeRef: ProductOwnerGroup.Value);
        selfRoute.OwnerGroupSid.ShouldBe(ProductOwnerGroup);
        selfRoute.A7GovernanceFallback.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DiscoveryAccessRequest_AcceptsProcedureProduct_AndRefusesPlainProcedureOrRetiredOrHiddenUniformly()
    {
        var procDef = MakeProcDefinition();
        var activeProd = MakeProcedureProduct(schema: "sales", name: "get_orders", status: DataProductStatus.Active);
        var retiredProd = MakeProcedureProduct(schema: "sales", name: "retired_proc", status: DataProductStatus.Retired);
        var hiddenProd = MakeProcedureProduct(schema: "sales", name: "hidden_proc", status: DataProductStatus.Active);

        var activeMeta = ProductCatalogProjector.Project(activeProd, null, Now, procDef);
        var retiredMeta = ProductCatalogProjector.Project(retiredProd, null, Now, procDef);
        var hiddenMeta = ProductCatalogProjector.Project(hiddenProd, null, Now, procDef);
        hiddenMeta = hiddenMeta with { Table = hiddenMeta.Table with { DiscoveryHidden = true } };
        var plainBaseTable = DiscoveryTestBuilder.MakeTable("erp", "orders", ownerTenantId: TenantA.Value);

        var tables = MakeTables(activeMeta, retiredMeta, hiddenMeta, plainBaseTable);

        var plainProcDef = MakeProcDefinition(schema: "", name: "plain_proc") with { ProductSchema = null };
        var registry = new InMemoryProcedureRegistry();
        registry.Register(procDef);
        registry.Register(plainProcDef);
        registry.MarkActive(plainProcDef.Name, new ProcedureValidationResult(true, [], ["order_id"], ["dbo.orders"], new Dictionary<string, string>()));
        var procCatalog = new FakeProcedureCatalog([registry.GetAll().Single(p => p.Definition.Name == "plain_proc")]);

        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.DenyAll(),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            gatewayOptions,
            Options.Create(new CatalogDiscoveryOptions()),
            procedureCatalog: procCatalog,
            procedureRegistry: registry);

        var consents = new CapturingConsentRequestService();
        var accessRequests = new DiscoveryAccessRequestService(
            discovery,
            consents,
            gatewayOptions,
            new FakeDiscoveryApprovalRepository(),
            Options.Create(new CatalogDiscoveryOptions()));

        var caller = DiscoveryTestBuilder.Caller(MakeUser(RegularUserSid));

        // Active procedure product is accepted.
        var ok = await accessRequests.RequestAsync(
            new DiscoveryAccessRequest(activeMeta.Identifier.Domain, activeMeta.Identifier.Schema, activeMeta.Identifier.TableName, "Need quarterly report", 14, null, null, null),
            caller);
        ok.Status.ShouldBe("PENDING");
        consents.Submissions.Count.ShouldBe(1);
        consents.Submissions[0].Domain.ShouldBe(activeMeta.Identifier.Domain);
        consents.Submissions[0].Schema.ShouldBe(activeMeta.Identifier.Schema);
        consents.Submissions[0].TableName.ShouldBe(activeMeta.Identifier.TableName);

        // Plain non-product procedure, unknown, retired, and hidden procedure products all return the exact same NOT_FOUND error.
        var deniedTargets = new[]
        {
            new TableIdentifier("erp", "procedure", "plain_proc"),
            ProductSource.ObjectOf(TenantA, "sales", "does_not_exist"),
            retiredMeta.Identifier,
            hiddenMeta.Identifier
        };

        var errors = new List<(string Code, string Message)>();
        foreach (var target in deniedTargets)
        {
            var ex = await Should.ThrowAsync<ConsentRequestException>(() => accessRequests.RequestAsync(
                new DiscoveryAccessRequest(target.Domain, target.Schema, target.TableName, "Need access", 7, null, null, null),
                caller));
            errors.Add((ex.Code, ex.Message));
        }

        errors.Distinct().Count().ShouldBe(1);
        errors[0].Code.ShouldBe(DiscoveryAccessRequestService.NotFoundCode);
        consents.Submissions.Count.ShouldBe(1);
    }

    [Fact]
    public async Task McpDatasetCatalog_ProcedureProduct_ReportsKindProcedureParametersOutputsAndCallProcedureHint()
    {
        var procDef = MakeProcDefinition();
        var procProduct = MakeProcedureProduct(visibility: CatalogVisibilityMode.Open);
        var procMeta = ProductCatalogProjector.Project(procProduct, null, Now, procDef);

        var tables = MakeTables(procMeta);

        var registry = new InMemoryProcedureRegistry();
        registry.Register(procDef);
        registry.MarkActive(procDef.Name, new ProcedureValidationResult(true, [], ["order_id", "email", "note"], ["dbo.orders"], new Dictionary<string, string>()));
        var procCatalog = new FakeProcedureCatalog([registry.GetAll().Single()]);

        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.DenyAll(),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            gatewayOptions,
            Options.Create(new CatalogDiscoveryOptions()),
            procedureCatalog: procCatalog,
            procedureRegistry: registry);

        var mcp = new McpDatasetCatalog(
            tables,
            new FakeDiscoveryConsentRepository(),
            new NoopExecutionService(),
            options: gatewayOptions,
            procedureCatalog: procCatalog,
            discoveryService: discovery);

        var caller = MakeUser(RegularUserSid);
        var list = await mcp.ListDatasetsAsync(caller);

        list.Datasets.Count.ShouldBe(1);
        var summary = list.Datasets[0];
        summary.Id.ShouldBe(Autheris.Application.Catalog.CatalogObjectNames.ShortName(procMeta.Identifier));
        summary.Kind.ShouldBe("PROCEDURE");
        summary.SqlName.ShouldBeNull();
        summary.GraphQlField.ShouldBeNull();
        summary.AccessStatus.ShouldBe("REQUEST_ACCESS");

        var desc = await mcp.DescribeDatasetAsync(caller, procMeta.Identifier.ToString());
        desc.Kind.ShouldBe("PROCEDURE");
        desc.SqlName.ShouldBeNull();
        desc.GraphQl.ShouldBeNull();
        desc.AccessStatus.ShouldBe("REQUEST_ACCESS");
        desc.Parameters.ShouldNotBeNull();
        desc.Parameters!.Select(static p => (p.Name, p.SqlType, p.IsRequired)).ShouldBe(
        [
            ("customer_id", "int", true),
            ("max_rows", "int", false)
        ]);
        desc.Outputs.ShouldNotBeNull();
        desc.Outputs!.Select(static o => (o.Name, o.Type)).ShouldBe(
        [
            ("order_id", "int"),
            ("email", "varchar(255)"),
            ("note", "unknown")
        ]);
        desc.OtherAccess.ShouldNotBeNull();
        desc.OtherAccess!.ShouldContain(p => p.Url == "call_procedure");
        desc.OtherAccess!.ShouldNotContain(p => p.Protocol.Contains("OData", StringComparison.OrdinalIgnoreCase));

        var brief = await mcp.DescribeDatasetAsync(caller, procMeta.Identifier.ToString(), language: null, brief: true);
        var briefWire = McpCatalogWire.Brief(brief);
        briefWire.Kind.ShouldBe("PROCEDURE");
        briefWire.Parameters!.Count.ShouldBe(2);
        briefWire.Outputs!.Count.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExternalCatalog_UnknownRetiredHiddenOrInaccessibleProcedureProduct_SameNotFound()
    {
        var procDef = MakeProcDefinition();
        var retiredProd = MakeProcedureProduct(schema: "sales", name: "retired_proc", status: DataProductStatus.Retired);
        var hiddenProd = MakeProcedureProduct(schema: "sales", name: "hidden_proc", status: DataProductStatus.Active, visibility: CatalogVisibilityMode.Open);
        var closedProd = MakeProcedureProduct(schema: "sales", name: "closed_proc", status: DataProductStatus.Active, visibility: CatalogVisibilityMode.OnRequest);

        var retiredMeta = ProductCatalogProjector.Project(retiredProd, null, Now, procDef);
        var hiddenMeta = ProductCatalogProjector.Project(hiddenProd, null, Now, procDef);
        hiddenMeta = hiddenMeta with { Table = hiddenMeta.Table with { DiscoveryHidden = true } };
        var closedMeta = ProductCatalogProjector.Project(closedProd, null, Now, procDef);

        var tables = MakeTables(retiredMeta, hiddenMeta, closedMeta);

        var products = new InMemoryDataProductRepository();
        foreach (var p in new[] { retiredProd, hiddenProd, closedProd })
        {
            await products.CreateProductAsync(p, new DataProductVersion(p.Id, 1, p.DefinitionHash, p.Definition, GovAdminSid, p.Authority, Now));
        }

        var domainsRepo = new InMemoryDomainRepo();
        var capabilities = new StubCapabilities(GovAdminSid);
        using var epochProvider = new GovernanceEpochProvider(domainsRepo, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
        using var protectionProvider = new ProtectionSnapshotProvider(tables, domainsRepo, epochProvider, new StaticCatalogVersionProvider(), productRepository: products);
        using var containerVisibility = new ContainerVisibilitySnapshotProvider(domainsRepo, new EmptyVisibilityGrantRepo(), new FakeDiscoveryConsentRepository(), capabilities, epochProvider, products: products);

        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.DenyAll(),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            gatewayOptions,
            Options.Create(new CatalogDiscoveryOptions()),
            protectionProvider: protectionProvider,
            containerVisibility: containerVisibility);

        var reader = new ExternalCatalogReader(
            tables,
            discovery,
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new NoopWorkflowConfigRepo(),
            new NoopCatalogChangeStore(),
            gatewayOptions,
            protectionProvider: protectionProvider,
            containerVisibility: containerVisibility,
            environment: new Autheris.Tests.Common.TestHostEnvironment());

        var caller = MakeUser(RegularUserSid);
        var probes = new[]
        {
            ProductSource.ObjectOf(TenantA, "sales", "unknown_proc").ToString(),
            retiredMeta.Identifier.ToString(),
            hiddenMeta.Identifier.ToString(),
            closedMeta.Identifier.ToString()
        };

        var results = new List<(int Status, string Code, string Detail)>();
        foreach (var probe in probes)
        {
            var res = await reader.GetObjectAsync(caller, TenantA, probe);
            res.IsSuccess.ShouldBeFalse();
            results.Add((res.Error!.StatusCode, res.Error.Code, res.Error.Detail));
        }

        results.Distinct().Count().ShouldBe(1);
        results[0].Status.ShouldBe(404);
        results[0].Code.ShouldBe("OBJECT_NOT_FOUND");
    }
}
