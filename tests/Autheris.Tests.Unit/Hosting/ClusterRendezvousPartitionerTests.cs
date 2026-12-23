namespace Autheris.Tests.Unit.Hosting;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Runtime.Cluster;
using Shouldly;
using Xunit;

public sealed class ClusterRendezvousPartitionerTests
{
    [Fact]
    public void OwnsKey_SingleNodeOrMissingMembership_ReturnsTrue()
    {
        ClusterRendezvousPartitioner.OwnsKey("sub-1", null, ["node-a", "node-b"]).ShouldBeTrue();
        ClusterRendezvousPartitioner.OwnsKey("sub-1", "", ["node-a", "node-b"]).ShouldBeTrue();
        ClusterRendezvousPartitioner.OwnsKey("sub-1", "node-a", []).ShouldBeTrue();
        ClusterRendezvousPartitioner.OwnsKey("sub-1", "node-a", ["node-a"]).ShouldBeTrue();
        ClusterRendezvousPartitioner.OwnsKey("sub-1", "node-missing", ["node-a", "node-b"]).ShouldBeTrue();
    }

    [Fact]
    public void IsAmongOwners_ThreeNodes_AssignsEachKeyToExactlyTwoNodes()
    {
        string[] nodes = ["node-1", "node-2", "node-3"];

        for (var i = 0; i < 100; i++)
        {
            var key = $"sub-{i:D3}";
            var owners = nodes.Where(n => ClusterRendezvousPartitioner.IsAmongOwners(key, n, nodes, 2)).ToList();
            owners.Count.ShouldBe(2);
            owners.ShouldContain(nodes.Single(n => ClusterRendezvousPartitioner.OwnsKey(key, n, nodes)));
        }

        ClusterRendezvousPartitioner.IsAmongOwners("sub-1", "node-1", ["node-1", "node-2"], 2).ShouldBeTrue();
    }

    [Fact]
    public void OwnsKey_ThreeNodes_AssignsEachKeyToExactlyOneNode()
    {
        string[] nodes = ["node-1", "node-2", "node-3"];
        var counts = nodes.ToDictionary(n => n, _ => 0, StringComparer.Ordinal);

        for (var i = 0; i < 100; i++)
        {
            var key = $"sub-{i:D3}";
            var owners = nodes.Where(n => ClusterRendezvousPartitioner.OwnsKey(key, n, nodes)).ToList();
            owners.Count.ShouldBe(1, $"Key {key} must be owned by exactly one node.");
            counts[owners[0]]++;
        }

        // Every node should own a non-trivial share of 100 keys.
        foreach (var node in nodes)
        {
            counts[node].ShouldBeGreaterThan(10);
        }
    }

    [Fact]
    public void OwnsKey_WhenNodeRemoved_OnlyKeysOwnedByRemovedNodeMigrate()
    {
        string[] threeNodes = ["node-a", "node-b", "node-c"];
        string[] twoNodes = ["node-a", "node-b"];

        for (var i = 0; i < 100; i++)
        {
            var key = $"sub-{i:D3}";
            var oldOwner = threeNodes.Single(n => ClusterRendezvousPartitioner.OwnsKey(key, n, threeNodes));
            var newOwner = twoNodes.Single(n => ClusterRendezvousPartitioner.OwnsKey(key, n, twoNodes));

            if (oldOwner != "node-c")
            {
                newOwner.ShouldBe(oldOwner);
            }
        }
    }

    [Fact]
    public void OwnsKey_WhenNodeAdded_ExistingNodesOnlyLoseKeysToNewNode()
    {
        string[] twoNodes = ["node-a", "node-b"];
        string[] threeNodes = ["node-a", "node-b", "node-c"];

        for (var i = 0; i < 100; i++)
        {
            var key = $"sub-{i:D3}";
            var oldOwner = twoNodes.Single(n => ClusterRendezvousPartitioner.OwnsKey(key, n, twoNodes));
            var newOwner = threeNodes.Single(n => ClusterRendezvousPartitioner.OwnsKey(key, n, threeNodes));

            if (newOwner != "node-c")
            {
                newOwner.ShouldBe(oldOwner);
            }
        }
    }
}
