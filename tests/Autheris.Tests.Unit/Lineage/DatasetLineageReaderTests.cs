namespace Autheris.Tests.Unit.Lineage;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Lineage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Lineage;
using Autheris.Tests.Unit.Catalog;
using Shouldly;
using Xunit;

/// <summary>The shared visibility-filtered lineage read of MCP <c>get_data_lineage</c> and the REST catalog detail.</summary>
public sealed class DatasetLineageReaderTests
{
    private static LineageNode Node(string id, string? tenant, params string[] downstream) =>
        new(id, "Orders", LineageNodeType.Table, downstream, OwnerTeam: "sales-team", TenantId: tenant);

    private static Task<DatasetLineageView?> ReadAsync(ILineageGraphStore store, string dataset, string[] visible, bool clusterAdmin = false, LineageReadLimits? limits = null)
    {
        var set = new HashSet<string>(visible, StringComparer.OrdinalIgnoreCase);
        return DatasetLineageReader.ReadAsync(
            store,
            (id, _) => Task.FromResult(set.Contains(id.ToString())),
            dataset,
            "t1",
            clusterAdmin,
            limits ?? LineageReadLimits.Default,
            CancellationToken.None);
    }

    /// <summary>raw.a -> stg.b -> mart.c -> rpt.d, all in tenant t1.</summary>
    private static LineageGraphStore Chain(string? hiddenTenant = "t1")
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([
            Node("s.raw.a", "t1", "s.stg.b"),
            Node("s.stg.b", hiddenTenant, "s.mart.c"),
            Node("s.mart.c", "t1", "s.rpt.d"),
            Node("s.rpt.d", "t1")]);
        return store;
    }

    [Fact]
    public async Task VisibleNode_ListsVisibleDownstream()
    {
        var store = new InMemoryLineageStore(Node("sales.dbo.orders", "t1", "sales.dbo.invoices"));

        var view = await ReadAsync(store, "sales.dbo.orders", ["sales.dbo.orders", "sales.dbo.invoices"]);

        view.ShouldNotBeNull();
        view.Name.ShouldBe("Orders");
        view.OwnerTeam.ShouldBe("sales-team");
        view.DownstreamNodes.ShouldBe(["sales.dbo.invoices"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenDownstream_IsOmitted()
    {
        var store = new InMemoryLineageStore(Node("sales.dbo.orders", "t1", "sales.dbo.invoices", "hr.dbo.salaries", "dashboard:revenue"));

        var view = await ReadAsync(store, "sales.dbo.orders", ["sales.dbo.orders", "sales.dbo.invoices"]);

        view!.DownstreamNodes.ShouldBe(["sales.dbo.invoices"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenNode_LooksUnknown()
    {
        var store = new InMemoryLineageStore(Node("hr.dbo.salaries", "t1", "hr.dbo.bonus"), Node("sales.dbo.foreign", "t2"));
        string[] visible = ["hr.dbo.bonus", "sales.dbo.foreign"];

        (await ReadAsync(store, "hr.dbo.salaries", visible)).ShouldBeNull();
        (await ReadAsync(store, "sales.dbo.foreign", visible)).ShouldBeNull();
        (await ReadAsync(store, "sales.dbo.unknown", visible)).ShouldBeNull();
    }

    [Fact]
    public async Task ClusterAdmin_SeesForeignTenantNode_StillFilteredByVisibility()
    {
        var store = new InMemoryLineageStore(Node("sales.dbo.foreign", "t2", "sales.dbo.hidden"));

        var view = await ReadAsync(store, "sales.dbo.foreign", ["sales.dbo.foreign"], clusterAdmin: true);

        view.ShouldNotBeNull();
        view.DownstreamNodes.ShouldBeEmpty();
    }

    [Fact]
    public async Task VisibleNode_ListsVisibleUpstream()
    {
        var store = Chain();

        var view = await ReadAsync(store, "s.mart.c", ["s.raw.a", "s.stg.b", "s.mart.c", "s.rpt.d"]);

        view!.UpstreamNodes.ShouldBe(["s.stg.b"]);
        view.DownstreamNodes.ShouldBe(["s.rpt.d"]);
        view.Depth.ShouldBe(1);
        view.Truncated.ShouldBeFalse();
    }

    [Fact]
    public async Task Depth_WalksBothDirections_NearestFirst()
    {
        var store = Chain();

        var view = await ReadAsync(store, "s.mart.c", ["s.raw.a", "s.stg.b", "s.mart.c", "s.rpt.d"], limits: new LineageReadLimits(3, 100));

        view!.UpstreamNodes.ShouldBe(["s.stg.b", "s.raw.a"]);
        view.DownstreamNodes.ShouldBe(["s.rpt.d"]);
        view.Depth.ShouldBe(3);
    }

    [Fact]
    public async Task DefaultUpstreamLookupOfTheInterface_GivesTheSameAnswer()
    {
        var store = new InMemoryLineageStore(Node("s.raw.a", "t1", "s.mart.c"), Node("s.mart.c", "t1"));

        var view = await ReadAsync(store, "s.mart.c", ["s.raw.a", "s.mart.c"]);

        view!.UpstreamNodes.ShouldBe(["s.raw.a"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenUpstream_IsNeverNamed()
    {
        var store = Chain();

        var view = await ReadAsync(store, "s.mart.c", ["s.mart.c", "s.rpt.d", "s.raw.a"], limits: new LineageReadLimits(3, 100));

        view!.UpstreamNodes.ShouldBeEmpty();
        view.UpstreamNodes.ShouldNotContain("s.stg.b");
        view.Truncated.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenIntermediateNode_IsNotTraversed()
    {
        var store = Chain();

        // stg.b is hidden: raw.a (visible) is reachable only through it and must not be listed in either direction.
        var fromMart = await ReadAsync(store, "s.mart.c", ["s.raw.a", "s.mart.c", "s.rpt.d"], limits: new LineageReadLimits(5, 100));
        var fromRaw = await ReadAsync(store, "s.raw.a", ["s.raw.a", "s.mart.c", "s.rpt.d"], limits: new LineageReadLimits(5, 100));

        fromMart!.UpstreamNodes.ShouldNotContain("s.raw.a");
        fromRaw!.DownstreamNodes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ForeignTenantUpstream_IsNeverReturned()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("s.mart.c", "t1")]);
        store.UpdateGraph([Node("s.feed.x", "t2", "s.mart.c")]);

        // Even when the foreign dataset is visible (shared), tenant t2's manifest adds no upstream to tenant t1's dataset.
        var view = await ReadAsync(store, "s.mart.c", ["s.mart.c", "s.feed.x"], limits: new LineageReadLimits(3, 100));

        view!.UpstreamNodes.ShouldBeEmpty();
        (await ReadAsync(store, "s.feed.x", ["s.mart.c", "s.feed.x"])).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ForeignTenantNode_IsNotTraversed()
    {
        // stg.b belongs to t2: listed when visible (catalog visibility decides), but never expanded for a t1 caller.
        var store = Chain(hiddenTenant: "t2");

        var view = await ReadAsync(store, "s.raw.a", ["s.raw.a", "s.stg.b", "s.mart.c", "s.rpt.d"], limits: new LineageReadLimits(5, 100));

        view!.DownstreamNodes.ShouldBe(["s.stg.b"]);
    }

    /// <summary>
    /// Issue #1818 (GOV2-2): tenant t2 ingested the same catalog table after t1; t1 still reads its own lineage of that table and never
    /// t2's, whatever the ingest order.
    /// </summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task SharedTableIngestedByAnotherTenant_KeepsTheCallersLineage()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("s.raw.t", "t1", "s.mart.one"), Node("s.mart.one", "t1")]);
        store.UpdateGraph([Node("s.raw.t", "t2", "s.mart.two"), Node("s.mart.two", "t2")]);

        var view = await ReadAsync(store, "s.raw.t", ["s.raw.t", "s.mart.one", "s.mart.two"]);

        view.ShouldNotBeNull();
        view.DownstreamNodes.ShouldBe(["s.mart.one"]);
        (await ReadAsync(store, "s.mart.one", ["s.raw.t", "s.mart.one", "s.mart.two"]))!.UpstreamNodes.ShouldBe(["s.raw.t"]);
        (await ReadAsync(store, "s.mart.two", ["s.raw.t", "s.mart.one", "s.mart.two"])).ShouldBeNull();
    }

    [Fact]
    public async Task NodeCap_TruncatesAndFlags()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("s.raw.a", "t1", "s.x.one", "s.x.two", "s.x.three")]);

        var view = await ReadAsync(store, "s.raw.a", ["s.raw.a", "s.x.one", "s.x.two", "s.x.three"], limits: new LineageReadLimits(1, 2));

        view!.DownstreamNodes.ShouldBe(["s.x.one", "s.x.two"]);
        view.Truncated.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenNodesBeyondTheCap_DoNotSetTruncated()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("s.raw.a", "t1", "s.x.one", "s.x.two", "s.hr.hidden")]);

        var view = await ReadAsync(store, "s.raw.a", ["s.raw.a", "s.x.one", "s.x.two"], limits: new LineageReadLimits(1, 2));

        view!.DownstreamNodes.ShouldBe(["s.x.one", "s.x.two"]);
        view.Truncated.ShouldBeFalse();
    }

    [Theory]
    [InlineData(null, 1)]
    [InlineData(0, 1)]
    [InlineData(-3, 1)]
    [InlineData(2, 2)]
    [InlineData(50, LineageReadLimits.MaxDepth)]
    public void Limits_ClampTheRequestedDepth(int? requested, int expected)
    {
        var limits = LineageReadLimits.For(requested);

        limits.Depth.ShouldBe(expected);
        limits.MaxNodesPerDirection.ShouldBe(LineageReadLimits.MaxNodes);
    }
}
