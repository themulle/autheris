namespace Autheris.Tests.Unit.Hosting.Cluster;

using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>Issue #1854: the one topology policy replaces the duplicated replica checks.</summary>
public sealed class ClusterTopologyTests
{
    [Theory]
    [InlineData(false, 1, false)]
    [InlineData(false, 0, false)]
    [InlineData(false, 2, true)]
    [InlineData(true, 1, true)]
    public void Declared_multi_node_follows_the_mode_or_the_replica_count(bool mode, int replicas, bool expected)
    {
        var options = new GatewayOptions { HighAvailability = new HighAvailabilityOptions { MultiNodeClusterMode = mode, Replicas = replicas } };

        ClusterTopology.IsDeclaredMultiNode(options).ShouldBe(expected);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Shared_cluster_state_is_redis(bool redis)
    {
        var options = new GatewayOptions { Caching = new CachingOptions { Redis = new RedisOptions { Enabled = redis } } };

        ClusterTopology.HasSharedClusterState(options).ShouldBe(redis);
    }
}
