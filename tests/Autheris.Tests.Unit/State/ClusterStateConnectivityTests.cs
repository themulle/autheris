namespace Autheris.Tests.Unit.State;

using System.Linq;
using Autheris.Infrastructure.State;
using NSubstitute;
using Shouldly;
using StackExchange.Redis;
using Xunit;

/// <summary>Issue #1852: the cluster state connectivity gauge behind the shipped Redis alert.</summary>
public sealed class ClusterStateConnectivityTests
{
    [Fact]
    public void Without_tracked_connection_there_is_no_measurement()
    {
        var connectivity = new ClusterStateConnectivity();

        connectivity.Current().ShouldBeNull();
        connectivity.Observe().ShouldBeEmpty();
    }

    [Fact]
    public void Reports_one_while_connected_and_zero_after_the_connection_drops()
    {
        var multiplexer = Substitute.For<IConnectionMultiplexer>();
        multiplexer.IsConnected.Returns(true);
        var connectivity = new ClusterStateConnectivity();
        connectivity.Track(multiplexer);

        connectivity.Observe().Single().Value.ShouldBe(1);

        multiplexer.IsConnected.Returns(false);

        connectivity.Observe().Single().Value.ShouldBe(0);
    }

    [Fact]
    public void Tracking_the_same_connection_twice_keeps_one_entry_and_any_disconnected_connection_reports_zero()
    {
        var connected = Substitute.For<IConnectionMultiplexer>();
        connected.IsConnected.Returns(true);
        var connectivity = new ClusterStateConnectivity();
        connectivity.Track(connected);
        connectivity.Track(connected);

        connectivity.Current().ShouldBe(1);

        var disconnected = Substitute.For<IConnectionMultiplexer>();
        connectivity.Track(disconnected);

        connectivity.Current().ShouldBe(0);
        connectivity.Observe().Count().ShouldBe(1);
    }

    [Fact]
    public void Gauge_is_published_on_the_core_meter_under_the_alerted_name()
    {
        RedisClusterStateProvider.ConnectedGauge.Name.ShouldBe("autheris_cluster_state_connected");
        RedisClusterStateProvider.ConnectedGauge.Meter.Name.ShouldBe("Autheris.Core");
    }
}
