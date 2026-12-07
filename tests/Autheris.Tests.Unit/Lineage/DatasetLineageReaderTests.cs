namespace Autheris.Tests.Unit.Lineage;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Lineage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Catalog;
using Shouldly;
using Xunit;

/// <summary>The shared visibility-filtered lineage read of MCP <c>get_data_lineage</c> and the REST catalog detail.</summary>
public sealed class DatasetLineageReaderTests
{
    private static LineageNode Node(string id, string? tenant, params string[] downstream) =>
        new(id, "Orders", LineageNodeType.Table, downstream, OwnerTeam: "sales-team", TenantId: tenant);

    private static Task<DatasetLineageView?> ReadAsync(InMemoryLineageStore store, string dataset, string[] visible, bool clusterAdmin = false)
    {
        var set = new HashSet<string>(visible, StringComparer.OrdinalIgnoreCase);
        return DatasetLineageReader.ReadAsync(
            store,
            (id, _) => Task.FromResult(set.Contains(id.ToString())),
            dataset,
            "t1",
            clusterAdmin,
            CancellationToken.None);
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
}
