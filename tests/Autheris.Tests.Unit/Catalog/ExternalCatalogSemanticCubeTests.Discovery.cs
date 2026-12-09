namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Shouldly;
using Xunit;

/// <summary>Issues #1753 and #1761: semantic model search by metric, query hints, access state and facets on the discovery surfaces.</summary>
public sealed partial class ExternalCatalogSemanticCubeTests
{
    private static readonly TableIdentifier OrdersBase = new("analytics", "public", "orders");

    private static FakeAccessDecisionPoint AllowOnly(Func<TableIdentifier, bool> allowed) => new(r =>
        allowed(r.Object.Identifier)
            ? TableAccessDecision.Allowed(r.Object.Identifier, new System.Collections.Generic.Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            : TableAccessDecision.Denied(r.Object.Identifier, "Denied") with { DenialKind = TableAccessDenialKind.ConsentMissing });

    private static async Task IngestAsync(CatalogRig rig)
    {
        var syncCaller = new Autheris.Application.Products.ProductCaller(new Sid("ci"), TenantA, IsDataProductAdmin: false, ViaSyncPath: true);
        await rig.Ingestion.ParseAndIngestAsync(BuildDbtManifestJson(), TenantA, syncCaller);
    }

    [Fact]
    public async Task Search_by_metric_label_finds_the_model_and_names_the_metric()
    {
        using var rig = BuildRig();
        await IngestAsync(rig);
        var caller = DiscoveryTestBuilder.Caller(MakeUserCaller());

        var page = await rig.Discovery.ListAsync(new DiscoveryQuery(Search: "Average", First: 50, Surface: DiscoverySurface.Mcp), caller);

        var model = page.Items.ShouldHaveSingleItem();
        model.Name.ShouldBe("orders");
        model.Kind.ShouldBe(DiscoveryObjectKind.SemanticModel);
        CatalogDiscoveryProjection.ToSearchHit(model, effectiveMode: null, language: null, query: "average order value")
            .MatchedMetrics.ShouldBe(["avg_order_value"]);

        var bySynonym = await rig.Discovery.ListAsync(new DiscoveryQuery(Search: "Gross Rev", First: 50, Surface: DiscoverySurface.Mcp), caller);
        bySynonym.Items.Select(static i => i.Name).ShouldContain("orders");
    }

    [Fact]
    public async Task Model_is_granted_when_the_semantic_query_path_allows_the_base_table()
    {
        using var rig = BuildRig(AllowOnly(id => id == OrdersBase));
        await IngestAsync(rig);
        var user = MakeUserCaller();
        var caller = DiscoveryTestBuilder.Caller(user);

        var orders = await rig.Discovery.GetAsync(SemanticVirtualTables.IdentifierFor(TenantA, "orders"), caller);
        orders!.Access.ShouldBe(DiscoveryAccessState.Granted);
        var customers = await rig.Discovery.GetAsync(SemanticVirtualTables.IdentifierFor(TenantA, "customers"), caller);
        customers!.Access.ShouldBe(DiscoveryAccessState.None);

        var granted = await rig.Discovery.ListAsync(new DiscoveryQuery(Domain: SemanticVirtualTables.Domain, First: 50, Access: DiscoveryAccessState.Granted), DiscoveryTestBuilder.Caller(user));
        granted.Items.Where(static i => i.Kind == DiscoveryObjectKind.SemanticModel).Select(static i => i.Name).ShouldBe(["orders"]);

        var described = await rig.McpCatalog.DescribeDatasetAsync(user, SemanticVirtualTables.IdentifierFor(TenantA, "orders").ToString());
        described.AccessStatus.ShouldBe("GRANTED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Virtual_table_grant_alone_is_not_granted()
    {
        // A decision point that allows the virtual tables but not their backing tables: a query would be denied.
        using var rig = BuildRig(AllowOnly(static id => SemanticVirtualTables.IsInSemanticDomain(id)));
        await IngestAsync(rig);
        var user = MakeUserCaller();

        var orders = await rig.Discovery.GetAsync(SemanticVirtualTables.IdentifierFor(TenantA, "orders"), DiscoveryTestBuilder.Caller(user));
        orders!.Access.ShouldNotBe(DiscoveryAccessState.Granted);

        var granted = await rig.Discovery.ListAsync(new DiscoveryQuery(Domain: SemanticVirtualTables.Domain, First: 50, Access: DiscoveryAccessState.Granted), DiscoveryTestBuilder.Caller(user));
        granted.Items.Where(static i => i.Kind == DiscoveryObjectKind.SemanticModel).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Semantic_object_deny_wins_over_base_table_allow()
    {
        using var rig = BuildRig(AllowOnly(id => id == OrdersBase));
        await IngestAsync(rig);
        await rig.Consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = SemanticVirtualTables.IdentifierFor(TenantA, "orders"),
            TenantId = TenantA,
            Effect = ConsentEffect.Deny,
            GranteeType = GranteeType.User,
            GranteeSid = CallerSid,
            ValidFrom = FixedNow.AddDays(-1),
            ValidTo = FixedNow.AddDays(30)
        });

        var orders = await rig.Discovery.GetAsync(SemanticVirtualTables.IdentifierFor(TenantA, "orders"), DiscoveryTestBuilder.Caller(MakeUserCaller()));

        orders!.Access.ShouldNotBe(DiscoveryAccessState.Granted);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Missing_base_table_is_not_granted()
    {
        var decider = new SemanticModelAccessDecider(FakeAccessDecisionPoint.AllowAll(), consentRepository: null);
        var model = new DbtSemanticModel("orders", "Orders", "analytics.public.orders", [], [], []);

        var decision = await decider.DecideModelReadAsync(MakeUserCaller(), TenantA, model, new InMemoryTableMetadataRepository(), default);

        decision.ShouldBeNull();
    }

    [Theory]
    [InlineData("orders")]
    [InlineData("semantic.orders")]
    [InlineData("SEMANTIC.orders")]
    [Trait("Category", "Security")]
    public async Task Issue1762_Describe_resolves_short_and_bare_model_names_and_emits_short_ids(string name)
    {
        using var rig = BuildRig(AllowOnly(id => id == OrdersBase), webSql: true);
        await IngestAsync(rig);
        var hash = SemanticVirtualTables.TenantSchema(TenantA);

        var described = await rig.McpCatalog.DescribeDatasetAsync(MakeUserCaller(), name);

        described.Id.ShouldBe("semantic.orders");
        described.Schema.ShouldBeEmpty();
        described.SqlName.ShouldBe("semantic.orders");
        System.Text.Json.JsonSerializer.Serialize(described).ShouldNotContain(hash);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1762_Foreign_tenant_short_name_answers_like_unknown_model()
    {
        using var rig = BuildRig(AllowOnly(id => id == OrdersBase), webSql: true);
        await IngestAsync(rig);
        var tenantB = DiscoveryTestBuilder.User(CallerSid.Value, "tenant-b", ["Analyst"]);

        var foreignShort = await Should.ThrowAsync<TableNotFoundException>(() => rig.McpCatalog.DescribeDatasetAsync(tenantB, "orders"));
        var foreignFull = await Should.ThrowAsync<TableNotFoundException>(() =>
            rig.McpCatalog.DescribeDatasetAsync(tenantB, SemanticVirtualTables.IdentifierFor(TenantA, "orders").ToString()));
        var unknown = await Should.ThrowAsync<TableNotFoundException>(() => rig.McpCatalog.DescribeDatasetAsync(tenantB, "no_such_model"));

        foreignShort.GetType().ShouldBe(unknown.GetType());
        foreignFull.GetType().ShouldBe(unknown.GetType());
    }

    [Fact]
    public async Task Describe_names_the_semantic_query_path_instead_of_row_access()
    {
        using var rig = BuildRig(AllowOnly(id => id == OrdersBase), webSql: true);
        await IngestAsync(rig);

        var described = await rig.McpCatalog.DescribeDatasetAsync(MakeUserCaller(), SemanticVirtualTables.IdentifierFor(TenantA, "orders").ToString());

        var otherAccess = described.OtherAccess.ShouldNotBeNull();
        var webSql = otherAccess.ShouldHaveSingleItem();
        webSql.Protocol.ShouldBe("WebSQL");
        webSql.Description.ShouldContain("FROM semantic.orders");
        webSql.Description.ShouldContain("MEASURE(");
        otherAccess.ShouldNotContain(p => p.Url.Contains("export/arrow", StringComparison.Ordinal) || p.Url == McpDatasetTools.SampleRows);
        var example = described.Examples.ShouldHaveSingleItem();
        example.Query.ShouldStartWith("SELECT fiscal_year, MEASURE(");
        example.Query.ShouldEndWith(" FROM semantic.orders GROUP BY fiscal_year");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Example_uses_only_dimensions_the_caller_can_see()
    {
        using var rig = BuildRig();
        await IngestAsync(rig);
        var obj = await rig.Discovery.GetAsync(SemanticVirtualTables.IdentifierFor(TenantA, "orders"), DiscoveryTestBuilder.Caller(MakeUserCaller()));
        obj.ShouldNotBeNull();

        McpDatasetCatalog.SemanticExampleMembers(obj).Dimension.ShouldBe("fiscal_year");

        var withheld = obj with { HiddenTextColumns = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase) { "fiscal_year" } };
        McpDatasetCatalog.SemanticExampleMembers(withheld).Dimension.ShouldBe("region");

        var allWithheld = obj with { HiddenTextColumns = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase) { "fiscal_year", "region", "order_date" } };
        var (metric, dimension) = McpDatasetCatalog.SemanticExampleMembers(allWithheld);
        dimension.ShouldBeNull();
        McpDatasetCatalog.SemanticModelSql("orders", metric!, dimension).ShouldNotContain("GROUP BY");

        var notListed = obj with { Columns = obj.Columns.Where(static c => c.Name != "fiscal_year").ToList() };
        McpDatasetCatalog.SemanticExampleMembers(notListed).Dimension.ShouldBe("region");
    }

    [Fact]
    public async Task Facets_count_semantic_models_in_their_own_domain()
    {
        using var rig = BuildRig();
        await IngestAsync(rig);

        var facets = await rig.ExternalReader.GetFacetsAsync(MakeUserCaller(), TenantA);

        facets.IsSuccess.ShouldBeTrue();
        var semantic = facets.Value!.Domains.Single(d => d.Domain == SemanticVirtualTables.Domain);
        semantic.Count.ShouldBe(3);
        semantic.Schemas.ShouldHaveSingleItem().Schema.ShouldBe(SemanticVirtualTables.TenantSchema(TenantA));
        facets.Value.Domains.Single(d => d.Domain == "analytics").Schemas.Single(s => s.Schema == "public").Count.ShouldBe(6);
    }
}
