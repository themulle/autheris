namespace Autheris.Domain.Options;

using System;

/// <summary>
/// The one topology policy of the gateway. <see cref="IsDeclaredMultiNode"/> is what the operator configured
/// (<c>HighAvailability:MultiNodeClusterMode</c> or <c>HighAvailability:Replicas</c> above 1); the start-up checks that require shared
/// state for several replicas ask it. <see cref="HasSharedClusterState"/> tells whether security state (token revocation, lockout,
/// rate limits, leases, epoch invalidation) is cluster-wide. The runtime peer detection compares the replicas it actually sees in the
/// governance database with the latter, so a deployment that runs several replicas without declaring them is detected as well.
/// </summary>
public static class ClusterTopology
{
    /// <summary>True when the configuration declares more than one replica.</summary>
    public static bool IsDeclaredMultiNode(GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.HighAvailability.MultiNodeClusterMode || options.HighAvailability.Replicas > 1;
    }

    /// <summary>True when security state is shared by all replicas (Redis cluster state). Without it every replica decides on its own.</summary>
    public static bool HasSharedClusterState(GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.Caching.Redis.Enabled;
    }
}
