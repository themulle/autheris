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
    [Fact]
    [Trait("Category", "Security")]
    public async Task Get_ViewOverDiscoveryHiddenBase_ReturnsNoOrigins()
    {
        var tables = new FakeDiscoveryTableRepository();
        var products = new InMemoryDataProductRepository();
        var hiddenBase = DiscoveryTestBuilder.MakeTable("secret_fin", "entries", schema: "ledger", hidden: true);
        tables.Tables.Add(hiddenBase);
        var (_, view) = await OriginVisibilityTestSupport.AddViewProductAsync(
            products, tables, TenantA, "reports", "ledger_view", hiddenBase.Identifier);
        var discovery = OriginVisibilityTestSupport.CreateService(tables, products);

        var discovered = await discovery.GetAsync(view.Identifier, DiscoveryTestBuilder.Caller(MakeUser(RegularUserSid)));

        discovered.ShouldNotBeNull();
        discovered.Origin.ShouldBeNull();
        discovered.Origins.ShouldBeNull();
        discovered.ReferencedTables.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Get_ProcedureProductWithHiddenReferencedTable_OmitsIt()
    {
        var procDef = MakeProcDefinition();
        var procProduct = MakeProcedureProduct(visibility: CatalogVisibilityMode.Open);
        var procMeta = ProductCatalogProjector.Project(procProduct, null, Now, procDef);
        procDef.TryResolveTable("dbo.orders", out var referencedId).ShouldBeTrue();

        var registry = new InMemoryProcedureRegistry();
        registry.Register(procDef);
        registry.MarkActive(procDef.Name, new ProcedureValidationResult(true, [], ["order_id"], ["dbo.orders"], new Dictionary<string, string>()));
        var products = new InMemoryDataProductRepository();
        await products.CreateProductAsync(
            procProduct,
            new DataProductVersion(procProduct.Id, 1, procProduct.DefinitionHash, procProduct.Definition, GovAdminSid, procProduct.Authority, Now));
        var caller = DiscoveryTestBuilder.Caller(MakeUser(RegularUserSid));

        var hiddenTables = MakeTables(procMeta, DiscoveryTestBuilder.MakeTable(
            referencedId.Domain, referencedId.TableName, schema: referencedId.Schema, hidden: true));
        var hidden = await OriginVisibilityTestSupport.CreateService(hiddenTables, products, registry)
            .GetAsync(procMeta.Identifier, caller);

        hidden.ShouldNotBeNull();
        hidden.ReferencedTables.ShouldBeNull();
        hidden.Origin.ShouldBeNull();

        var visibleTables = MakeTables(procMeta, DiscoveryTestBuilder.MakeTable(
            referencedId.Domain, referencedId.TableName, schema: referencedId.Schema));
        var visible = await OriginVisibilityTestSupport.CreateService(visibleTables, products, registry)
            .GetAsync(procMeta.Identifier, caller);

        visible.ShouldNotBeNull();
        visible.ReferencedTables.ShouldBe(["dbo.orders"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FilterDiscoverableAsync_ScopeLoadFails_ReturnsEmptySet()
    {
        var tables = MakeTables(DiscoveryTestBuilder.MakeTable("erp", "orders", ownerTenantId: TenantA.Value));
        var discovery = OriginVisibilityTestSupport.CreateService(tables, new InMemoryDataProductRepository());
        var caller = DiscoveryTestBuilder.Caller(MakeUser(RegularUserSid));
        var candidate = new TableIdentifier("erp", "dbo", "orders");

        (await discovery.FilterDiscoverableAsync([candidate], caller)).ShouldBe([candidate]);

        var failing = MakeTables();
        failing.FailWith = new InvalidOperationException("store down");
        var failedService = OriginVisibilityTestSupport.CreateService(failing, new InMemoryDataProductRepository());
        (await failedService.FilterDiscoverableAsync([candidate], caller)).ShouldBeEmpty();
    }
}
