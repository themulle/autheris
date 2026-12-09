namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Products;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class ProcedureCallNameTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly Sid OwnerGroup = new("S-1-5-21-900-100-512");
    private static readonly Sid AdminSid = new("S-1-5-21-900-100-99");
    private static readonly Sid UserSid = new("S-1-5-21-900-100-42");
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private const string RegisteredName = "orders_in_region";
    private const string Label = "Orders in region";

    private static ClaimsPrincipal DelegatedUser() =>
        ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(TenantA.Value, UserSid.Value, scopes: ExternalApiPermissions.CatalogRead);

    private static ClaimsPrincipal AppReader() =>
        ExternalCatalogTestHarness.BuildAppPrincipal(TenantA.Value, "regular-app", ExternalApiPermissions.CatalogRead);

    private static ProcedureDefinition MakeDefinition(string productSchema = "sales", string? tenant = null) =>
        new(
            Name: RegisteredName,
            Summary: "Orders per region",
            ProcedureName: "dbo.usp_OrdersInRegion",
            Mode: ProcedureMode.Read,
            DataSource: "erp",
            Parameters: [new ProcedureParameter("region", "varchar(20)", typeof(string), IsRequired: true, Description: "Region")],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: "dbo.orders",
            ClearedResultColumns: [],
            RequiredRoles: [],
            TimeoutSeconds: 30,
            DeclaredOutputs: ["order_id"])
        {
            ProductSchema = productSchema,
            ProductOwner = OwnerGroup.Value,
            TenantId = tenant,
            DeclaredOutputTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["order_id"] = "int" }
        };

    private static DataProduct MakeProduct(DataProductKind kind, string name, string schema = "sales") =>
        new(
            Id: Guid.NewGuid(),
            Tenant: TenantA,
            Schema: schema,
            Name: name,
            Kind: kind,
            Definition: kind == DataProductKind.Procedure ? "erp.dbo.usp_OrdersInRegion" : "SELECT * FROM erp.dbo.orders",
            DefinitionHash: "hash-" + name,
            BaseObjects: [new TableIdentifier("erp", "dbo", kind == DataProductKind.Procedure ? "usp_OrdersInRegion" : "orders")],
            Columns: [],
            CreatedBy: AdminSid,
            Authority: ProductCreatorAuthority.DataProductAdmin,
            Status: DataProductStatus.Active,
            ManagedBy: "Git",
            Load: LoadSettings.Default,
            Limits: ProductLimits.Default,
            Description: "Product",
            OwnerGroupSid: OwnerGroup,
            Visibility: CatalogVisibilityMode.Open);

    private static ExternalCatalogReader BuildReader(FakeDiscoveryTableRepository tables, InMemoryProcedureRegistry registry)
    {
        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var consents = new InMemoryExternalConsentRepository();
        var owners = new PerUserOwnershipRepository();
        var artifacts = new FakeDiscoveryArtifactStore();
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
            procedureRegistry: registry);
        return new ExternalCatalogReader(
            tables,
            discovery,
            consents,
            owners,
            new InMemoryExternalWorkflowRepository(),
            new InMemoryCatalogChangeStore(),
            gatewayOptions,
            artifacts,
            new FakeTimeProvider(Now),
            procedureRegistry: registry,
            environment: new Autheris.Tests.Common.TestHostEnvironment());
    }

    private static TableMetadata ProcedureMeta(DataProduct product, ProcedureDefinition def, string? displayName = null)
    {
        var meta = ProductCatalogProjector.Project(product, null, Now, def);
        return displayName is null ? meta : meta with { Table = meta.Table with { DisplayName = displayName } };
    }

    [Fact]
    public async Task CallName_ProcedureProduct_EqualsRegisteredNameAndNotDisplayLabel_InListDetailAndAppPath()
    {
        var def = MakeDefinition(tenant: TenantA.Value);
        var registry = new InMemoryProcedureRegistry();
        registry.Register(def);
        var product = MakeProduct(DataProductKind.Procedure, RegisteredName);
        var meta = ProcedureMeta(product, def, Label);
        var tables = new FakeDiscoveryTableRepository();
        tables.Tables.Add(meta);
        var reader = BuildReader(tables, registry);

        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var list = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery());
            list.IsSuccess.ShouldBeTrue();
            var item = list.Value!.Items.Single();
            item.DisplayName.ShouldBe(Label);
            item.CallName.ShouldBe(RegisteredName);

            var single = await reader.GetObjectAsync(caller, TenantA, meta.Identifier.ToString());
            single.IsSuccess.ShouldBeTrue();
            single.Value!.DisplayName.ShouldBe(Label);
            single.Value.CallName.ShouldBe(RegisteredName);
        }

        registry.TryGet(TenantA, RegisteredName, out var byCallName).ShouldBeTrue();
        byCallName!.Definition.Name.ShouldBe(RegisteredName);
        registry.TryGet(TenantA, Label, out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CallName_ForeignTenantRegistryEntry_IsAbsent()
    {
        var registry = new InMemoryProcedureRegistry();
        registry.Register(MakeDefinition(tenant: TenantB.Value));
        var product = MakeProduct(DataProductKind.Procedure, RegisteredName);
        var meta = ProcedureMeta(product, MakeDefinition(tenant: TenantA.Value), Label);
        var tables = new FakeDiscoveryTableRepository();
        tables.Tables.Add(meta);
        var reader = BuildReader(tables, registry);

        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var list = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery());
            list.IsSuccess.ShouldBeTrue();
            list.Value!.Items.ShouldAllBe(static i => i.CallName == null);

            var single = await reader.GetObjectAsync(caller, TenantA, meta.Identifier.ToString());
            single.IsSuccess.ShouldBeTrue();
            single.Value!.CallName.ShouldBeNull();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CallName_ProductSchemaMismatch_IsAbsent()
    {
        var registry = new InMemoryProcedureRegistry();
        registry.Register(MakeDefinition(productSchema: "other_schema", tenant: TenantA.Value));
        var product = MakeProduct(DataProductKind.Procedure, RegisteredName);
        var meta = ProcedureMeta(product, MakeDefinition(tenant: TenantA.Value), Label);
        var tables = new FakeDiscoveryTableRepository();
        tables.Tables.Add(meta);
        var reader = BuildReader(tables, registry);

        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var list = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery());
            list.IsSuccess.ShouldBeTrue();
            list.Value!.Items.ShouldAllBe(static i => i.CallName == null);

            var single = await reader.GetObjectAsync(caller, TenantA, meta.Identifier.ToString());
            single.IsSuccess.ShouldBeTrue();
            single.Value!.CallName.ShouldBeNull();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CallName_NonProcedureObjects_AreAbsent()
    {
        var def = MakeDefinition(tenant: TenantA.Value);
        var registry = new InMemoryProcedureRegistry();
        registry.Register(def);
        // A view product whose name equals a registered procedure name must still not carry a call name.
        var viewProduct = MakeProduct(DataProductKind.View, RegisteredName, schema: "views");
        var viewMeta = ProductCatalogProjector.Project(viewProduct, Now, Now);
        var table = DiscoveryTestBuilder.MakeTable("sales", "orders", ownerTenantId: TenantA.Value);
        var tables = new FakeDiscoveryTableRepository();
        tables.Tables.AddRange([table, viewMeta]);
        var reader = BuildReader(tables, registry);

        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var list = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery());
            list.IsSuccess.ShouldBeTrue();
            list.Value!.Items.Count.ShouldBe(2);
            list.Value.Items.ShouldAllBe(static i => i.Kind != "procedure" && i.CallName == null);

            foreach (var id in new[] { table.Identifier, viewMeta.Identifier })
            {
                var single = await reader.GetObjectAsync(caller, TenantA, id.ToString());
                single.IsSuccess.ShouldBeTrue();
                single.Value!.CallName.ShouldBeNull();
            }
        }
    }
}
