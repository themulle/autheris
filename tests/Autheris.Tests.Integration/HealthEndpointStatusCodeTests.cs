using System.Net;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Api.Endpoints.Health;
using Autheris.Api.Hosting.Warmup;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>Probes keep their HTTP status codes; only the status word moved to UPPER_SNAKE (CI-only).</summary>
public sealed class HealthEndpointStatusCodeTests
{
    private sealed class IdleDrain : ITrafficDrainController
    {
        public bool IsDraining => false;
        public int ActiveQueryCount => 0;
        public void InitiateGracefulShutdown() { }
        public void MarkCompleted() { }
        public IDisposable TrackQuery() => new Noop();
        public Task WaitForCompletionAsync(TimeSpan timeout, CancellationToken cancellationToken = default) => Task.CompletedTask;

        private sealed class Noop : IDisposable
        {
            public void Dispose() { }
        }
    }

    private sealed class FixedHealth(bool healthy) : IGatewayHealthCheckService
    {
        public Task<GatewayHealthReport> CheckHealthAsync(CancellationToken ct = default) => Task.FromResult(new GatewayHealthReport(healthy, []));
        public Task<GatewayHealthReport> CheckReadinessAsync(CancellationToken ct = default) => Task.FromResult(new GatewayHealthReport(healthy, []));
    }

    private static async Task<(HttpStatusCode Status, string Path, string Word)> GetAsync(string path, bool healthy)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<ITrafficDrainController>(new IdleDrain());
        builder.Services.AddSingleton<IGatewayHealthCheckService>(new FixedHealth(healthy));
        builder.Services.AddSingleton<ReadinessProbe>();
        builder.Services.AddSingleton<IStartupWarmupState>(new StartupWarmupState(WarmupPhase.Ready));

        await using var app = builder.Build();
        app.MapHealthEndpoints(new GatewayOptions(), app.Environment);
        await app.StartAsync();
        var response = await app.GetTestClient().GetAsync(path);
        var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        return (response.StatusCode, path, json.GetProperty("status").GetString()!);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Readiness_Unhealthy_Returns503_WithUpperSnakeStatus()
    {
        var (status, _, word) = await GetAsync("/health/ready", healthy: false);

        status.ShouldBe(HttpStatusCode.ServiceUnavailable);
        word.ShouldBe("UNHEALTHY");
    }

    [Fact]
    public async Task Liveness_Returns200_WithUpperSnakeStatus()
    {
        var (status, _, word) = await GetAsync("/health/live", healthy: true);

        status.ShouldBe(HttpStatusCode.OK);
        word.ShouldBe("LIVE");
    }
}
