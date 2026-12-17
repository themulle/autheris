namespace Autheris.Api.Middleware;

using System;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Security;
using Autheris.Application.Runtime.Cluster;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Fails every request closed with <c>503 CLUSTER_TOPOLOGY_CONFLICT</c> (Retry-After) while the runtime peer detection reports several
/// replicas without shared cluster state outside Development: their token revocation, lockout, rate limits and leases would be per
/// replica. Health probes and the metrics endpoint stay reachable so the condition can be observed; readiness is unchanged (the condition
/// is not pod-local). The body carries fixed text only. A host without the governance store registers no peer state and is never gated.
/// </summary>
public sealed class ClusterTopologyGateMiddleware(RequestDelegate next, ClusterPeerState? state = null)
{
    internal const int RetryAfterSeconds = 30;

    internal const string Title =
        "Several gateway replicas run without shared cluster state; requests are refused until the deployment is corrected.";

    private readonly RequestDelegate _next = next ?? throw new ArgumentNullException(nameof(next));
    private readonly ClusterPeerState? _state = state;

    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (_state is not { RejectsRequests: true } || GatewayEndpointMetadata.IsHealthProbe(context) || GatewayEndpointMetadata.IsMetricsEndpoint(context))
        {
            return _next(context);
        }

        return GatewayProblemWriter.WriteAsync(
            context,
            StatusCodes.Status503ServiceUnavailable,
            Title,
            ApiErrorCodes.ClusterTopologyConflict,
            RetryAfterSeconds,
            limit: null,
            context.TraceIdentifier,
            context.RequestAborted);
    }
}
