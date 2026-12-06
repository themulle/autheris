namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.Products;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ExternalCatalogProductOriginSecurityTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly Sid OwnerGroupSid = new("S-1-5-21-900-100-10");
    private static readonly Sid AdminSid = new("S-1-5-21-900-100-99");
    private static readonly Sid UserSid = new("S-1-5-21-900-100-42");
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private static ClaimsPrincipal DelegatedUser(TenantId? tenant = null) =>
        ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(
            (tenant ?? TenantA).Value,
            UserSid.Value,
            scopes: ExternalApiPermissions.CatalogRead);

    private static ClaimsPrincipal AppReader(TenantId? tenant = null) =>
        ExternalCatalogTestHarness.BuildAppPrincipal(
            (tenant ?? TenantA).Value,
            "regular-app",
            ExternalApiPermissions.CatalogRead);

    private static EffectiveProtection MakeProtection(ContainerRef container, CatalogVisibilityMode visibility = CatalogVisibilityMode.Open) =>
        new(
            Container: container,
            OwnerGroupSid: OwnerGroupSid,
            TableClass: ProtectionClass.Confidential,
            DeclaredTableClass: ProtectionClass.Confidential,
            TableMaskCategory: null,
            Columns: new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
            Visibility: visibility);

    private static ProcedureDefinition ParseSensitiveProc(string tenantId, string name, string domain, string procName)
    {
        string yaml = $"""
            name: {name}
            data_source: {domain}
            procedure: {procName}
            result_table: dbo.salaries
            referenced_tables:
              - dbo.salaries
            outputs:
              - name: bonus_amount
                type: decimal(18,2)
                description: Confidential executive bonus marker
                source: dbo.salaries.bonus
            """;

        return ProcedureDefinitionParser.ParseYaml(yaml, name, allowRlsNone: false, maxTimeoutSeconds: 60) with
        {
            ProductSchema = "secret_hr",
            ProductOwner = OwnerGroupSid.Value,
            ProductVisibility = CatalogVisibilityMode.OnRequest,
            TenantId = tenantId
        };
    }

    private static DataProduct MakeProduct(
        TenantId tenant,
        string schema,
        string name,
        DataProductKind kind,
        string defText,
        TableIdentifier baseObj,
        CatalogVisibilityMode visibility) =>
        new(
            Id: Guid.NewGuid(),
            Tenant: tenant,
            Schema: schema,
            Name: name,
            Kind: kind,
            Definition: defText,
            DefinitionHash: $"hash-{tenant.Value}-{schema}-{name}",
            BaseObjects: [baseObj],
            Columns: [],
            CreatedBy: AdminSid,
            Authority: ProductCreatorAuthority.DataProductAdmin,
            Status: DataProductStatus.Active,
            ManagedBy: "Git",
            Load: LoadSettings.Default,
            Limits: ProductLimits.Default,
            Description: "Sensitive product",
            OwnerGroupSid: OwnerGroupSid,
            Visibility: visibility);

    [Fact]
    public async Task HiddenAndUngrantedAndForeignProducts_RevealZeroOriginOutputsOrReferencedTables()
    {
        var registry = new InMemoryProcedureRegistry();
        var hiddenDef = ParseSensitiveProc(TenantA.Value, "hidden_comp", "secret_hr", "dbo.usp_HiddenComp");
        var onRequestDef = ParseSensitiveProc(TenantA.Value, "gated_comp", "gated_hr", "dbo.usp_GatedComp");
        var foreignDef = ParseSensitiveProc(TenantB.Value, "foreign_comp", "foreign_hr", "dbo.usp_ForeignComp");
        registry.Register(hiddenDef);
        registry.Register(onRequestDef);
        registry.Register(foreignDef);

        var products = new InMemoryDataProductRepository();
        var hiddenProc = MakeProduct(
            TenantA, "secret_hr", "hidden_comp", DataProductKind.Procedure,
            "secret_hr.dbo.usp_HiddenComp", new TableIdentifier("secret_hr", "dbo", "usp_HiddenComp"), CatalogVisibilityMode.Open);
        var gatedProc = MakeProduct(
            TenantA, "secret_hr", "gated_comp", DataProductKind.Procedure,
            "gated_hr.dbo.usp_GatedComp", new TableIdentifier("gated_hr", "dbo", "usp_GatedComp"), CatalogVisibilityMode.OnRequest);
        var foreignProc = MakeProduct(
            TenantB, "secret_hr", "foreign_comp", DataProductKind.Procedure,
            "foreign_hr.dbo.usp_ForeignComp", new TableIdentifier("foreign_hr", "dbo", "usp_ForeignComp"), CatalogVisibilityMode.Open);
        var hiddenView = MakeProduct(
            TenantA, "secret_fin", "hidden_ledger", DataProductKind.View,
            "SELECT * FROM secret_fin.ledger.entries", new TableIdentifier("secret_fin", "ledger", "entries"), CatalogVisibilityMode.Open);

        foreach (var p in new[] { hiddenProc, gatedProc, foreignProc, hiddenView })
        {
            await products.CreateProductAsync(
                p,
                new DataProductVersion(p.Id, 1, p.DefinitionHash, p.Definition, AdminSid, p.Authority, Now));
        }

        var hiddenProcMeta = ProductCatalogProjector.Project(hiddenProc, null, Now, hiddenDef);
        hiddenProcMeta = hiddenProcMeta with { Table = hiddenProcMeta.Table with { DiscoveryHidden = true } };
        var gatedProcMeta = ProductCatalogProjector.Project(gatedProc, null, Now, onRequestDef);
        var foreignProcMeta = ProductCatalogProjector.Project(foreignProc, null, Now, foreignDef);
        var hiddenViewMeta = ProductCatalogProjector.Project(hiddenView, Now, Now);
        hiddenViewMeta = hiddenViewMeta with { Table = hiddenViewMeta.Table with { DiscoveryHidden = true } };
        var publicTable = DiscoveryTestBuilder.MakeTable("public_dom", "orders", ownerTenantId: TenantA.Value);

        var tables = new FakeDiscoveryTableRepository();
        tables.Tables.AddRange([publicTable, hiddenProcMeta, gatedProcMeta, foreignProcMeta, hiddenViewMeta]);

        var publicContainer = new ContainerRef(ContainerKind.Domain, Guid.NewGuid());
        var gatedContainer = new ContainerRef(ContainerKind.DataProduct, gatedProc.Id);
        var protections = new StubProtectionProvider(new Dictionary<TableIdentifier, EffectiveProtection>
        {
            [publicTable.Identifier] = MakeProtection(publicContainer, CatalogVisibilityMode.Open),
            [gatedProcMeta.Identifier] = MakeProtection(gatedContainer, CatalogVisibilityMode.OnRequest)
        });
        var ungrantedSnapshot = new ContainerVisibilitySnapshot(
            containers: new Dictionary<ContainerRef, ContainerInfo>
            {
                [publicContainer] = new ContainerInfo(publicContainer, "Public Domain", null, null, CatalogVisibilityMode.Open, OwnerGroupSid),
                [gatedContainer] = new ContainerInfo(gatedContainer, "Secret HR", null, null, CatalogVisibilityMode.OnRequest, OwnerGroupSid)
            },
            catalogGrantedContainers: new HashSet<ContainerRef>(),
            ownedContainers: new HashSet<ContainerRef>(),
            dataGrantedTables: new HashSet<TableIdentifier>(),
            isGovernance: false,
            isItAdmin: false,
            groupsComplete: true);
        var visibilityProvider = new StaticContainerVisibilityProvider(ungrantedSnapshot);

        var pdp = FakeAccessDecisionPoint.AllowAll();
        var consents = new InMemoryExternalConsentRepository();
        var approvals = new InMemoryExternalApprovalRepository();
        var owners = new PerUserOwnershipRepository();
        var artifacts = new FakeDiscoveryArtifactStore();
        var audit = new FakeAuditWriter();
        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var discovery = new DiscoveryService(
            tables,
            pdp,
            consents,
            approvals,
            owners,
            artifacts,
            audit,
            gatewayOptions,
            Options.Create(new CatalogDiscoveryOptions()),
            protectionProvider: protections,
            containerVisibility: visibilityProvider,
            procedureRegistry: registry,
            productRepository: products);

        var reader = new ExternalCatalogReader(
            tables,
            discovery,
            consents,
            owners,
            new InMemoryExternalWorkflowRepository(),
            new InMemoryCatalogChangeStore(),
            gatewayOptions,
            artifacts,
            new FakeTimeProvider(Now),
            protectionProvider: protections,
            containerVisibility: visibilityProvider,
            procedureRegistry: registry,
            productRepository: products,
            environment: new Autheris.Tests.Common.TestHostEnvironment());

        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var list = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery());
            list.IsSuccess.ShouldBeTrue();
            list.Value!.Items.Select(static i => i.ObjectId).ShouldBe([publicTable.Identifier.ToString()]);

            var facets = await reader.GetFacetsAsync(caller, TenantA);
            facets.IsSuccess.ShouldBeTrue();
            facets.Value!.TotalCount.ShouldBe(1);
            facets.Value.Domains.Select(static d => d.Domain).ShouldBe(["public_dom"]);

            foreach (var originDomain in new[] { "secret_hr", "gated_hr", "foreign_hr", "secret_fin" })
            {
                var filtered = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Domain: originDomain));
                filtered.IsSuccess.ShouldBeTrue();
                filtered.Value!.Items.ShouldBeEmpty();
            }

            foreach (var hiddenId in new[] { hiddenProcMeta.Identifier, gatedProcMeta.Identifier, foreignProcMeta.Identifier, hiddenViewMeta.Identifier })
            {
                var single = await reader.GetObjectAsync(caller, TenantA, hiddenId.ToString());
                single.IsSuccess.ShouldBeFalse();
                single.Error!.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
            }
        }
    }

    [Fact]
    public async Task VisibleProcedureProduct_DeniedHiddenOrRestrictedOutputs_DoNotLeakMetadata()
    {
        const string yaml = """
            name: get_comp
            data_source: hr
            procedure: dbo.usp_GetComp
            result_table: dbo.employees
            outputs:
              - name: emp_id
                type: int
                description: Public employee id
                source: dbo.employees.id
              - name: denied_salary
                type: decimal(18,2)
                description: Secret executive salary formula
                source: dbo.employees.salary
              - name: internal_flag
                type: bit
                description: Internal audit flag
              - name: ssn
                type: varchar(32)
                description: Masked social security number text
                source: dbo.employees.ssn
            """;

        var procDef = ProcedureDefinitionParser.ParseYaml(yaml, "get_comp", allowRlsNone: false, maxTimeoutSeconds: 60) with
        {
            ProductSchema = "hr",
            ProductOwner = OwnerGroupSid.Value,
            ProductVisibility = CatalogVisibilityMode.Open,
            TenantId = TenantA.Value
        };

        var registry = new InMemoryProcedureRegistry();
        registry.Register(procDef);

        var products = new InMemoryDataProductRepository();
        var procProduct = MakeProduct(
            TenantA, "hr", "get_comp", DataProductKind.Procedure,
            "hr.dbo.usp_GetComp", new TableIdentifier("hr", "dbo", "usp_GetComp"), CatalogVisibilityMode.Open);
        await products.CreateProductAsync(
            procProduct,
            new DataProductVersion(procProduct.Id, 1, procProduct.DefinitionHash, procProduct.Definition, AdminSid, procProduct.Authority, Now));

        await using var harness = ExternalCatalogTestHarness.Create(
            discoveryOptions: new CatalogDiscoveryOptions
            {
                Discovery = new CatalogDiscoverySettings { HideMaskedColumnCatalogTextForRestrictedScopes = true }
            },
            procedureRegistry: registry,
            productRepository: products);
        harness.RegisterExternalSystem(TenantA.Value, "catalog-sync-admin", enabled: true);

        var projected = ProductCatalogProjector.Project(procProduct, null, Now, procDef);
        projected = projected with
        {
            Columns = projected.Columns.Select(c =>
                string.Equals(c.ColumnName, "internal_flag", StringComparison.OrdinalIgnoreCase)
                    ? new TableColumn { Id = c.Id, TableId = c.TableId, ColumnName = c.ColumnName, DataType = c.DataType, Description = c.Description, DiscoveryHidden = true }
                    : c).ToList()
        };
        harness.Tables.Tables.Add(projected);

        harness.Pdp.Decide = _ => TableAccessDecision.Allowed(
            projected.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["emp_id"] = ColumnAccessLevel.Clear,
                ["denied_salary"] = ColumnAccessLevel.Deny,
                ["ssn"] = ColumnAccessLevel.Mask
            },
            rowFilterSql: "dept_id = @dept",
            hasUnconstrainedColumnAllow: true) with
        {
            HiddenCatalogTextColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "ssn" }
        };

        var reader = harness.GetReader();

        // Delegated person caller: denied_salary and internal_flag are excluded; masked ssn description is redacted.
        var userSingle = await reader.GetObjectAsync(DelegatedUser(), TenantA, projected.Identifier.ToString());
        userSingle.IsSuccess.ShouldBeTrue();
        var userOutputs = userSingle.Value!.Outputs!;
        userOutputs.Select(static o => o.Name).ShouldBe(["emp_id", "ssn"]);
        userOutputs.Single(o => o.Name == "emp_id").Description.ShouldBe("Public employee id");
        userOutputs.Single(o => o.Name == "emp_id").Source.ShouldBe("dbo.employees.id");
        userOutputs.Single(o => o.Name == "ssn").Description.ShouldBeNull();
        userSingle.Value.SamplesAvailable.ShouldBeFalse();

        // Regular app caller does not see internal_flag (DiscoveryHidden).
        var appSingle = await reader.GetObjectAsync(AppReader(), TenantA, projected.Identifier.ToString());
        appSingle.IsSuccess.ShouldBeTrue();
        appSingle.Value!.Outputs!.Select(static o => o.Name).ShouldNotContain("internal_flag");

        // Admin app caller with Catalog.Read.Admin may inspect DiscoveryHidden column metadata when authorized.
        var appAdmin = ExternalCatalogTestHarness.BuildAppPrincipal(
            TenantA.Value,
            "catalog-sync-admin",
            ExternalApiPermissions.CatalogRead,
            ExternalApiPermissions.CatalogReadAdmin);
        var adminSingle = await reader.GetObjectAsync(appAdmin, TenantA, projected.Identifier.ToString());
        adminSingle.IsSuccess.ShouldBeTrue();
        adminSingle.Value!.Outputs!.Select(static o => o.Name).ShouldContain("internal_flag");
    }

    private sealed record OriginRig(
        ExternalCatalogReader Reader,
        TableMetadata Derived,
        TableMetadata Base,
        TableMetadata Other);

    private static async Task<OriginRig> BuildOriginRigAsync(bool semantic)
    {
        var baseId = new TableIdentifier("secret_fin", "ledger", "entries");
        var baseTable = DiscoveryTestBuilder.MakeTable(baseId.Domain, baseId.TableName, ownerTenantId: TenantA.Value, schema: baseId.Schema);
        var other = DiscoveryTestBuilder.MakeTable("public_dom", "orders", ownerTenantId: TenantA.Value);
        var products = new InMemoryDataProductRepository();
        TableMetadata derived;
        DataProduct product;
        if (semantic)
        {
            var semTenantSchema = Autheris.Application.Catalog.Semantic.SemanticVirtualTables.TenantSchema(TenantA);
            product = MakeProduct(
                TenantA, Autheris.Application.Catalog.Semantic.SemanticVirtualTables.Domain, "ledger_model", DataProductKind.SemanticModel,
                "{}", baseId, CatalogVisibilityMode.Open);
            var semId = Autheris.Application.Catalog.Semantic.SemanticVirtualTables.IdentifierFor(TenantA, "ledger_model");
            derived = new TableMetadata
            {
                Identifier = semId,
                OwnerTenantId = TenantA.Value,
                CatalogTags = ["semantic_model"],
                Table = new Table
                {
                    Id = product.Id,
                    SchemaName = semTenantSchema,
                    TableName = "ledger_model",
                    DocumentationSource = Autheris.Application.Catalog.Semantic.SemanticVirtualTables.SourceMarker,
                    ObjectKind = DiscoveryObjectKind.SemanticModel,
                    IsActive = true
                }
            };
        }
        else
        {
            product = MakeProduct(
                TenantA, "reports", "ledger_view", DataProductKind.View,
                "SELECT * FROM secret_fin.ledger.entries", baseId, CatalogVisibilityMode.Open);
            derived = ProductCatalogProjector.Project(product, Now, Now);
        }

        await products.CreateProductAsync(
            product,
            new DataProductVersion(product.Id, 1, product.DefinitionHash, product.Definition, AdminSid, product.Authority, Now));

        var tables = new FakeDiscoveryTableRepository();
        tables.Tables.AddRange([baseTable, other, derived]);

        var openContainer = new ContainerRef(ContainerKind.Domain, Guid.NewGuid());
        var gatedContainer = new ContainerRef(ContainerKind.DataProduct, Guid.NewGuid());
        var protections = new StubProtectionProvider(new Dictionary<TableIdentifier, EffectiveProtection>
        {
            [other.Identifier] = MakeProtection(openContainer, CatalogVisibilityMode.Open),
            [derived.Identifier] = MakeProtection(openContainer, CatalogVisibilityMode.Open),
            [baseTable.Identifier] = MakeProtection(gatedContainer, CatalogVisibilityMode.OnRequest)
        });
        var snapshot = new ContainerVisibilitySnapshot(
            containers: new Dictionary<ContainerRef, ContainerInfo>
            {
                [openContainer] = new ContainerInfo(openContainer, "Open", null, null, CatalogVisibilityMode.Open, OwnerGroupSid),
                [gatedContainer] = new ContainerInfo(gatedContainer, "Gated", null, null, CatalogVisibilityMode.OnRequest, OwnerGroupSid)
            },
            catalogGrantedContainers: new HashSet<ContainerRef>(),
            ownedContainers: new HashSet<ContainerRef>(),
            dataGrantedTables: new HashSet<TableIdentifier>(),
            isGovernance: false,
            isItAdmin: false,
            groupsComplete: true);
        var visibilityProvider = new StaticContainerVisibilityProvider(snapshot);

        var consents = new InMemoryExternalConsentRepository();
        var owners = new PerUserOwnershipRepository();
        var artifacts = new FakeDiscoveryArtifactStore();
        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.AllowAll(),
            consents,
            new InMemoryExternalApprovalRepository(),
            owners,
            artifacts,
            new FakeAuditWriter(),
            gatewayOptions,
            Options.Create(new CatalogDiscoveryOptions()),
            protectionProvider: protections,
            containerVisibility: visibilityProvider,
            productRepository: products);
        var reader = new ExternalCatalogReader(
            tables,
            discovery,
            consents,
            owners,
            new InMemoryExternalWorkflowRepository(),
            new InMemoryCatalogChangeStore(),
            gatewayOptions,
            artifacts,
            new FakeTimeProvider(Now),
            protectionProvider: protections,
            containerVisibility: visibilityProvider,
            productRepository: products,
            environment: new Autheris.Tests.Common.TestHostEnvironment());
        return new OriginRig(reader, derived, baseTable, other);
    }

    [Fact]
    public async Task ViewOverContainerHiddenBase_ReturnsNoOriginReferencedTablesOrFacetBucket_ForUserAndApp()
    {
        var rig = await BuildOriginRigAsync(semantic: false);

        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var list = await rig.Reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery());
            list.IsSuccess.ShouldBeTrue();
            var item = list.Value!.Items.Single(i => i.ObjectId == rig.Derived.Identifier.ToString());
            list.Value.Items.ShouldNotContain(i => i.ObjectId == rig.Base.Identifier.ToString());
            item.Origin.ShouldBeNull();
            item.Origins.ShouldBeNull();
            item.ReferencedTables.ShouldBeNull();

            var single = await rig.Reader.GetObjectAsync(caller, TenantA, rig.Derived.Identifier.ToString());
            single.IsSuccess.ShouldBeTrue();
            single.Value!.Origin.ShouldBeNull();
            single.Value.Origins.ShouldBeNull();
            single.Value.ReferencedTables.ShouldBeNull();

            var facets = await rig.Reader.GetFacetsAsync(caller, TenantA);
            facets.IsSuccess.ShouldBeTrue();
            facets.Value!.TotalCount.ShouldBe(2);
            facets.Value.Domains.ShouldNotContain(static d => d.Domain == "secret_fin");
            facets.Value.Domains.ShouldContain(d => d.Domain == rig.Derived.Identifier.Domain && d.Count == 1);
        }
    }

    [Fact]
    public async Task DomainFilterOnHiddenBaseDomain_ReturnsNoDerivedProduct_ForUserAndApp()
    {
        var rig = await BuildOriginRigAsync(semantic: false);

        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var byDomain = await rig.Reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Domain: "secret_fin"));
            byDomain.IsSuccess.ShouldBeTrue();
            byDomain.Value!.Items.ShouldBeEmpty();

            var bySchema = await rig.Reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Schema: "ledger"));
            bySchema.IsSuccess.ShouldBeTrue();
            bySchema.Value!.Items.ShouldBeEmpty();
        }
    }

    [Fact]
    public async Task SemanticModelOverHiddenBase_ReturnsNoOrigin_ForUserAndApp()
    {
        var rig = await BuildOriginRigAsync(semantic: true);

        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var list = await rig.Reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Kind: "semantic_model"));
            list.IsSuccess.ShouldBeTrue();
            var item = list.Value!.Items.Single(i => i.ObjectId == rig.Derived.Identifier.ToString());
            item.Origin.ShouldBeNull();

            var single = await rig.Reader.GetObjectAsync(caller, TenantA, rig.Derived.Identifier.ToString());
            single.IsSuccess.ShouldBeTrue();
            single.Value!.Origin.ShouldBeNull();

            var byDomain = await rig.Reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Domain: "secret_fin"));
            byDomain.Value!.Items.ShouldBeEmpty();
        }
    }

    private sealed class StaticContainerVisibilityProvider(ContainerVisibilitySnapshot snapshot) : IContainerVisibilitySnapshotProvider
    {
        public ValueTask<ContainerVisibilitySnapshot> GetAsync(TenantId tenant, ClaimsPrincipal principal, CancellationToken ct = default) =>
            ValueTask.FromResult(snapshot);
    }

    private sealed class StubProtectionProvider(Dictionary<TableIdentifier, EffectiveProtection> protections) : IProtectionSnapshotProvider
    {
        public EffectiveProtection Get(TenantId tenant, TableIdentifier table) =>
            protections.TryGetValue(table, out var p) ? p : MakeProtection(new ContainerRef(ContainerKind.Domain, Guid.Empty));

        public ValueTask<EffectiveProtection> GetAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(Get(tenant, table));

        public ValueTask<IReadOnlyDictionary<TableIdentifier, EffectiveProtection>> ResolveManyAsync(
            TenantId tenant,
            IReadOnlyList<TableMetadata> tables,
            CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, EffectiveProtection>>(protections);
    }
}
