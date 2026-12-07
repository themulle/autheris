namespace Autheris.Api.Endpoints;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Options;
using Autheris.Api.Endpoints.Health;
using Autheris.Api.Extensions;
using Autheris.Api.Hosting.Warmup;
using Autheris.Api.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Hosting;

public static class HealthEndpoints
{
    /// <summary>
    /// Security mode reported in the Development health details: any DANGER entry -> "INSECURE_DEV_MODE",
    /// only WARN entries -> "STRICT_WITH_WARNINGS", none -> "STRICT_ZERO_TRUST".
    /// </summary>
    internal static string GetSecurityMode(GatewayOptions gatewayOptions)
    {
        ArgumentNullException.ThrowIfNull(gatewayOptions);
        if (gatewayOptions.HasAnyDangerBypassActive)
        {
            return "INSECURE_DEV_MODE";
        }

        return gatewayOptions.HasAnyWarningActive ? "STRICT_WITH_WARNINGS" : "STRICT_ZERO_TRUST";
    }

    public static IEndpointRouteBuilder MapHealthEndpoints(this IEndpointRouteBuilder app, GatewayOptions gatewayOptions, IHostEnvironment environment)
    {
        app.MapGet("/health/live", () =>
        {
            if (environment.IsDevelopment())
            {
                return Results.Ok(new
                {
                    status = ApiStatusValues.Live,
                    timestamp = DateTimeOffset.UtcNow,
                    securityMode = GetSecurityMode(gatewayOptions)
                });
            }

            return Results.Ok(new
            {
                status = ApiStatusValues.Live,
                timestamp = DateTimeOffset.UtcNow
            });
        }).AllowAnonymous().WithHealthProbe().WithAuditExemption("Operational health probe");

        app.MapGet("/health/ready", (
            ITrafficDrainController controller,
            [FromServices] ReadinessProbe? readinessProbe,
            [FromServices] IGraphQlExecutorGate? executorGate,
            [FromServices] IStartupWarmupState? warmupState,
            [FromServices] IMcpSchemaDiscoveryState? mcpDiscovery,
            CancellationToken ct) => HandleReadyAsync(controller, readinessProbe, executorGate, warmupState, gatewayOptions, environment, ct, mcpDiscovery))
        .AllowAnonymous().WithHealthProbe().WithAuditExemption("Operational health probe");

        return app;
    }

    internal static async Task<IResult> HandleReadyAsync(
        ITrafficDrainController controller,
        ReadinessProbe? readinessProbe,
        IGraphQlExecutorGate? executorGate,
        IStartupWarmupState? warmupState,
        GatewayOptions gatewayOptions,
        IHostEnvironment environment,
        CancellationToken ct,
        IMcpSchemaDiscoveryState? mcpDiscovery = null)
    {
        if (controller.IsDraining)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }

        if (readinessProbe != null)
        {
            var report = await readinessProbe.CheckHealthAsync(ct).ConfigureAwait(false);
            if (!report.IsHealthy)
            {
                if (environment.IsDevelopment())
                {
                    return Results.Json(new
                    {
                        status = ApiStatusValues.Unhealthy,
                        timestamp = DateTimeOffset.UtcNow,
                        securityMode = GetSecurityMode(gatewayOptions),
                        activeBypasses = gatewayOptions.GetAllActiveBypasses(),
                        activeWarnings = gatewayOptions.GetActiveWarnings(),
                        components = report.Components
                    }, statusCode: StatusCodes.Status503ServiceUnavailable);
                }

                return Results.Json(new
                {
                    status = ApiStatusValues.Unhealthy,
                    timestamp = DateTimeOffset.UtcNow
                }, statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        }

        var gateState = executorGate?.State ?? ExecutorGateState.Pending;
        if (gateState != ExecutorGateState.Ready)
        {
            return NotReady(gateState == ExecutorGateState.Pending ? ApiStatusValues.Warming : ApiStatusValues.Unhealthy, gateState, warmupState?.Phase);
        }

        // Issue #1109: the MCP tools are discovered from the built executor in the background; not registered means no MCP.
        var mcpPhase = mcpDiscovery?.Phase ?? McpSchemaDiscoveryPhase.Ready;
        if (mcpPhase != McpSchemaDiscoveryPhase.Ready)
        {
            return NotReady(mcpPhase == McpSchemaDiscoveryPhase.Pending ? ApiStatusValues.Warming : ApiStatusValues.Unhealthy, gateState, warmupState?.Phase);
        }

        var phase = warmupState?.Phase ?? WarmupPhase.Pending;
        if (phase != WarmupPhase.Ready)
        {
            return NotReady(ApiStatusValues.Warming, gateState, phase);
        }

        if (environment.IsDevelopment())
        {
            return Results.Ok(new
            {
                status = ApiStatusValues.Ready,
                timestamp = DateTimeOffset.UtcNow,
                securityMode = GetSecurityMode(gatewayOptions),
                activeBypasses = gatewayOptions.GetAllActiveBypasses(),
                activeWarnings = gatewayOptions.GetActiveWarnings()
            });
        }

        return Results.Ok(new
        {
            status = ApiStatusValues.Ready,
            timestamp = DateTimeOffset.UtcNow
        });

        IResult NotReady(string status, ExecutorGateState gate, WarmupPhase? phase)
        {
            if (environment.IsDevelopment())
            {
                return Results.Json(new
                {
                    status,
                    timestamp = DateTimeOffset.UtcNow,
                    securityMode = GetSecurityMode(gatewayOptions),
                    // Development-only diagnostics, never returned in production: they carry the raw state names for operators and are not part of the wire contract.
                    executorGate = gate.ToString(),
                    warmupPhase = phase?.ToString() ?? "Unknown",
                    mcpSchemaDiscovery = mcpDiscovery?.Phase.ToString() ?? "NotRegistered"
                }, statusCode: StatusCodes.Status503ServiceUnavailable);
            }

            return Results.Json(new { status, timestamp = DateTimeOffset.UtcNow }, statusCode: StatusCodes.Status503ServiceUnavailable);
        }
    }
}
