namespace Autheris.Tests.Unit.Hosting;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class TrafficDrainHostedServiceTests
{
    private sealed class NoopLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() { }
    }

    [Fact]
    public async Task Draining_StartsInTheStoppingPhase_BeforeAnyHostedServiceIsStopped()
    {
        var controller = new TrafficDrainController();
        var options = Options.Create(new GatewayOptions { HighAvailability = new HighAvailabilityOptions { DrainDelaySeconds = 0 } });
        var service = new TrafficDrainHostedService(controller, options, NullLogger<TrafficDrainHostedService>.Instance, new NoopLifetime());

        service.ShouldBeAssignableTo<IHostedLifecycleService>();
        controller.IsDraining.ShouldBeFalse();

        await ((IHostedLifecycleService)service).StoppingAsync(CancellationToken.None);

        controller.IsDraining.ShouldBeTrue();
    }
}
