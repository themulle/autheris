namespace Autheris.Tests.Unit.Catalog;

using Autheris.Domain.Security;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Tenancy;
using Autheris.Tests.Unit.Dbt;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// WP-DT-3 (DT-A-7, DT-SC-08): the default tenant D is the catalog owner. Its GovernanceAdmin sees the whole physical catalog metadata; every
/// other tenant stays confined; a principal without tenant and without D has no catalog standing. The widening never reaches a tenant-scoped
/// object (virtual tables, semantic catalog, consents, audit).
/// </summary>
[Trait("Category", "Security")]
public sealed class DefaultTenantCatalogScopeTests
{

    private static readonly TableMetadata Orders = Wp0.Table("sales", "orders");
    private static readonly TableMetadata Invoices = Wp0.Table("finance", "invoices");
    private static readonly TableMetadata Countries = Wp0.Table("ref", "countries");

    private static TableMetadata Virtual(string name = "m")
    {
        var id = SemanticVirtualTables.IdentifierFor(name);
        return new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = name,
                DocumentationSource = SemanticVirtualTables.SourceMarker,
                IsActive = true,
                DataSourceType = DataSourceType.Sql
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
        };
    }

    private static GatewayOptions OptionsWithDefault(params string[] shared) => new()
    {
        Tenancy = new TenancyOptions { DefaultTenantId = defaultTenant },
        Catalog = new Autheris.Domain.Options.DataCatalogOptions { SharedTables = shared }
    };

    private static async Task<string[]> StaticVisibleAsync(
        ClaimsPrincipal user, IEnumerable<TableMetadata> tables, params Consent[] consents)
    {
        var visible = await CatalogVisibility.VisibleTablesAsync(
            tables.ToList(), user, Wp0.Consents(consents), contract: null, sharedTables: null, default);
        return visible.Select(t => t.Identifier.ToString()).Order().ToArray();
    }

    private static string[] Ids(params TableMetadata[] tables) => tables.Select(t => t.Identifier.ToString()).Order().ToArray();

    // ---- Scope matrix (DT-A-7) ----------------------------------------------------------------------------------------------------

    [Fact]
    public void GovernanceAdmin_Default_Tenant_Is_CatalogOwner_Claimless_And_With_Claim()
    {
        CallerScopeResolver.Resolve(Wp0.User("ga", ["GovernanceAdmin"])).ShouldBe(CallerScope.CatalogOwner);
        CallerScopeResolver.Resolve(Wp0.User("ga", ["GovernanceAdmin"])).ShouldBe(CallerScope.CatalogOwner);
    }

    [Fact]
    public void GovernanceAdmin_Other_Tenant_Is_Tenant_Scope_Never_Owner()
        => CallerScopeResolver.Resolve(Wp0.User("ga", ["GovernanceAdmin"])).ShouldBe(CallerScope.Tenant);

    [Fact]
    public void NonAdmin_In_Default_Tenant_Is_Subject_Not_Owner()
    {
        CallerScopeResolver.Resolve(Wp0.User("u")).ShouldBe(CallerScope.Subject);
        CallerScopeResolver.Resolve(Wp0.User("u")).ShouldBe(CallerScope.Subject);
    }

    [Fact]
    public void Claimless_Scope_Is_None_Without_Default()
    {
        CallerScopeResolver.Resolve(Wp0.User("ga", ["GovernanceAdmin"])).ShouldBe(CallerScope.None);
        CallerScopeResolver.Resolve(Wp0.User("u")).ShouldBe(CallerScope.None);
    }

    [Theory]
    [InlineData(TenantResolutionOutcome.Unresolved)]
    [InlineData(TenantResolutionOutcome.Invalid)]
    [InlineData(TenantResolutionOutcome.Unauthenticated)]
    public void Resolution_Without_Tenant_Is_None_Even_For_Default_Tenant_Admin(TenantResolutionOutcome outcome)
        => CallerScopeResolver.Resolve(Wp0.User("ga", ["GovernanceAdmin"]), new TenantResolution(outcome)).ShouldBe(CallerScope.None);

    [Theory]
    [InlineData(TenantResolutionOutcome.FromClaim)]
    [InlineData(TenantResolutionOutcome.FromRealm)]
    [InlineData(TenantResolutionOutcome.DefaultAssigned)]
    public void Resolution_With_Tenant_Of_Any_Source_Gives_The_Same_Owner_Scope(TenantResolutionOutcome outcome)
        => CallerScopeResolver.Resolve(Wp0.User("ga", ["GovernanceAdmin"]), new TenantResolution(outcome)).ShouldBe(CallerScope.CatalogOwner);

    [Fact]
    public void Invalid_Claim_Is_None_Even_With_Default()
        => CallerScopeResolver.Resolve(Wp0.User("ga", ["GovernanceAdmin"])).ShouldBe(CallerScope.None);

    [Fact]
    public void ClusterAdmin_Is_Global_With_And_Without_Default()
    {
        CallerScopeResolver.Resolve(Wp0.User("root", ["ClusterAdmin"])).ShouldBe(CallerScope.Global);
        CallerScopeResolver.Resolve(Wp0.User("root", ["ClusterAdmin"])).ShouldBe(CallerScope.Global);
    }

    // ---- Physical catalog (CatalogVisibility engine: Arrow, Trino, Iceberg, MCP, explanation) --------------------------------------

    [Fact]
    public async Task GovernanceAdmin_Default_Tenant_Sees_Whole_Catalog()
    {
        var claimless = await StaticVisibleAsync(Wp0.User("ga", ["GovernanceAdmin"]), [Orders, Invoices, Countries]);
        var withClaim = await StaticVisibleAsync(Wp0.User("ga", ["GovernanceAdmin"]), [Orders, Invoices, Countries]);

        claimless.ShouldBe(Ids(Orders, Invoices, Countries));
        withClaim.ShouldBe(Ids(Orders, Invoices, Countries));
    }

    [Fact]
    public async Task GovernanceAdmin_Other_Tenant_Confined()
    {
        var visible = await StaticVisibleAsync(
            Wp0.User("ga", ["GovernanceAdmin"]), [Orders, Invoices, Countries],
            Wp0.Allow(Orders.Identifier, "S-OWNER"));

        visible.ShouldBe(Ids(Orders));
    }

    [Fact]
    public async Task Claimless_Without_Default_Sees_Nothing_Whatever_The_Role()
    {
        var consents = new[] { Wp0.Allow(Orders.Identifier, "S-X") };

        (await StaticVisibleAsync(Wp0.User("S-X", ["GovernanceAdmin"]), [Orders], consents)).ShouldBeEmpty();
        (await StaticVisibleAsync(Wp0.User("S-X"), [Orders], consents)).ShouldBeEmpty();
    }

    [Fact]
    public async Task DT_SC_08_Default_Tenant_Foreign_Virtual_Tables_Dropped()
    {
        var ownVirtual = Virtual("own_model");
        var foreignVirtual = Virtual("foreign_model");

        var visible = await StaticVisibleAsync(Wp0.User("ga", ["GovernanceAdmin"]), [Orders, ownVirtual, foreignVirtual]);

        visible.ShouldBe(Ids(Orders, ownVirtual));
    }

    [Fact]
    public async Task DT_SC_08_Other_Tenant_GA_Cannot_See_Default_Tenant_Scoped_Objects()
    {
        var defaultVirtual = Virtual("d_model");
        var ownVirtual = Virtual("a_model");

        var visible = await StaticVisibleAsync(
            Wp0.User("ga", ["GovernanceAdmin"]), [Orders, defaultVirtual, ownVirtual],
            Wp0.Allow(Orders.Identifier, "S-OWNER"), Wp0.Allow(ownVirtual.Identifier, "S-OWNER"));

        visible.ShouldBe(Ids(Orders, ownVirtual));
    }

    [Fact]
    public async Task Default_Tenant_Subject_Uses_Only_Consents_Of_Its_Own_Tenant()
    {
        var consents = new[]
        {
            Wp0.Allow(Orders.Identifier, "S-U", "id"),
            Wp0.Allow(Invoices.Identifier, "S-U", "id")
        };

        var visible = await StaticVisibleAsync(Wp0.User("S-U"), [Orders, Invoices], consents);

        visible.ShouldBe(Ids(Orders));
    }

    // ---- One visibility service (REST, GraphQL, MCP) ------------------------------------------------------------------------------

    [Theory]
    [InlineData(CatalogChannel.Rest)]
    [InlineData(CatalogChannel.GraphQl)]
    [InlineData(CatalogChannel.Mcp)]
    public async Task DT_SC_08_Default_Tenant_Widening_Is_Metadata_Only_Across_Channels(CatalogChannel channel)
    {
        var tables = Wp0.Tables(Orders, Invoices, Countries, Virtual(), Virtual(), Virtual());
        var service = CatalogVisibilityTestFactory.Create(tables, Wp0.Consents(), OptionsWithDefault());

        var owner = await service.GetVisibleAsync(new CatalogCaller(Wp0.User("ga", ["GovernanceAdmin"]), channel));

        owner.Scope.ShouldBe(CallerScope.CatalogOwner);
        owner.Tables.Select(t => t.Identifier.ToString()).Order().ShouldBe(Ids(Orders, Invoices, Countries, Virtual()));
    }

    [Fact]
    public async Task DT_SC_08_Default_Tenant_GA_Cannot_Read_Other_Tenant_Scoped_Objects_Mixed()
    {
        var tables = Wp0.Tables(Orders, Virtual("d"), Virtual("a"));
        var service = CatalogVisibilityTestFactory.Create(tables, Wp0.Consents(Wp0.Allow(Orders.Identifier, "S-A")), OptionsWithDefault());

        var visible = await service.GetVisibleAsync(new CatalogCaller(Wp0.User("ga", ["GovernanceAdmin"]), CatalogChannel.Rest));

        visible.Tables.ShouldNotContain(t => t.Identifier == Virtual("a").Identifier);
        // Even with the channel naming the foreign tenant, the principal's own tenant decides the class and the virtual-table drop.
        var spoofed = await service.GetVisibleAsync(new CatalogCaller(Wp0.User("ga", ["GovernanceAdmin"]), CatalogChannel.Rest));
        spoofed.Tables.ShouldNotContain(t => t.Identifier == Virtual("a").Identifier);
    }

    [Fact]
    public async Task DT_SC_08_No_Cross_Tenant_Leakage_Mixed_Deployment()
    {
        var vD = Virtual("d");
        var vA = Virtual("a");
        var vB = Virtual("b");
        var tables = Wp0.Tables(Orders, Invoices, Countries, vD, vA, vB);
        var consents = Wp0.Consents(
            Wp0.Allow(Orders.Identifier, "S-A-GA"),
            Wp0.Allow(vA.Identifier, "S-A-GA"),
            Wp0.Allow(Invoices.Identifier, "S-B-GA"),
            Wp0.Allow(vB.Identifier, "S-B-GA"));
        var service = CatalogVisibilityTestFactory.Create(tables, consents, OptionsWithDefault());

        async Task<string[]> For(string sid) =>
            (await service.GetVisibleAsync(new CatalogCaller(Wp0.User(sid, ["GovernanceAdmin"]), CatalogChannel.Rest)))
                .Tables.Select(t => t.Identifier.ToString()).Order().ToArray();

        (await For("S-D-GA")).ShouldBe(Ids(Orders, Invoices, Countries, vD));
        (await For("S-A-GA")).ShouldBe(Ids(Orders, vA));
        (await For("S-B-GA")).ShouldBe(Ids(Invoices, vB));
    }

    [Fact]
    public async Task Claimless_Admin_Without_Default_Gets_The_Empty_Set_From_The_Service()
    {
        var service = CatalogVisibilityTestFactory.Create(Wp0.Tables(Orders), Wp0.Consents(Wp0.Allow(Orders.Identifier, "ga")), OptionsWithDefault());

        var visible = await service.GetVisibleAsync(new CatalogCaller(Wp0.User("ga", ["GovernanceAdmin"]), CatalogChannel.Rest));

        visible.Tables.ShouldBeEmpty();
    }

    // ---- Tenant-scoped objects stay confined (semantic catalog, schema names, audit) ---------------------------------------------------

    [Fact]
    public void Virtual_Table_Schema_Is_Tenant_Keyed_For_The_Default_Tenant_Too()
    {
        SemanticVirtualTables.SchemaFor().ShouldBe(SemanticVirtualTables.TenantSchema());
        SemanticVirtualTables.SchemaFor().ShouldNotBe(SemanticVirtualTables.SchemaFor());
        SemanticVirtualTables.BelongsToTenant(Virtual()).ShouldBeTrue();
        SemanticVirtualTables.BelongsToTenant(Virtual()).ShouldBeFalse();
    }

    [Fact]
    public async Task DT_SC_08_Semantic_Catalog_Is_Keyed_By_Tenant_Also_For_The_Default_Tenant()
    {
        var options = Options.Create(OptionsWithDefault());
        var catalog = new InMemorySemanticCatalog(options);
        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m_a"));
        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m_d"));

        (await catalog.ListMetricsAsync(null)).Select(m => m.Name).ShouldBe(["m_d"]);
        (await catalog.ListMetricsAsync(null)).Select(m => m.Name).ShouldBe(["m_a"]);
        (await catalog.ListMetricsAsync(null)).ShouldBeEmpty();
    }

    [Fact]
    public void SemanticTenancy_Caller_Tenant_Follows_The_Resolution()
    {
        var tenancy = SemanticTenancy.FromOptions(Options.Create(OptionsWithDefault()));
        var noDefault = SemanticTenancy.FromOptions(Options.Create(OptionsWithDefault()));

        tenancy.ResolveCallerTenant(Wp0.User("u")).ShouldBe(D);
        tenancy.ResolveCallerTenant(Wp0.User("u")).ShouldBe(A);
        noDefault.ResolveCallerTenant(Wp0.User("u")).ShouldBeNull();
        tenancy.IsCatalogOwner().ShouldBeTrue();
        tenancy.IsCatalogOwner().ShouldBeFalse();
        noDefault.IsCatalogOwner().ShouldBeFalse();
    }

    [Fact]
    public async Task DT_SC_08_Default_Tenant_GA_Audit_Query_Is_Own_Tenant_Only()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        AuditLogPageQuery? seen = null;
        repo.QueryAuditLogPageAsync(Arg.Do<AuditLogPageQuery>(q => seen = q), Arg.Any<CancellationToken>()).Returns(new AuditLogPage([], null));
        HttpContext Context()
        {
            var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
            ctx.User = Wp0.User("S-D-GA", ["GovernanceAdmin"]);
            ctx.Items[SecurityPrincipalContext.TenantIdItemKey] = D;
            return ctx;
        }

        await GovernanceEndpoints.ListAuditPageAsync(Context(), repo, null, null, null, null);
        seen.ShouldNotBeNull();
        seen!.Tenant.ShouldBe(D);

        seen = null;
        var foreign = await GovernanceEndpoints.ListAuditPageAsync(Context(), repo, null, null, null, "platform");
        seen.ShouldBeNull();
        var render = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        render.Response.Body = new MemoryStream();
        await foreign.ExecuteAsync(render);
        render.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
    }
}
