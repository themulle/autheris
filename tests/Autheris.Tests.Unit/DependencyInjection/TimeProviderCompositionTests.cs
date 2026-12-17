namespace Autheris.Tests.Unit.DependencyInjection;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Api.Configuration;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>WAVE3-TIME-SC-01: production composition registers only <see cref="TimeProvider.System"/>; no key selects a clock.</summary>
public sealed class TimeProviderCompositionTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void WAVE3_TIME_SC_01_DiCompositionProduction_ResolvesTimeProviderSystem()
    {
        IHostEnvironment environment = new TestHostEnvironment(Environments.Development);
        environment.ContentRootPath = System.IO.Path.GetTempPath();
        var configuration = new ConfigurationManager();
        configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
            ["Gateway:GovernanceDb:ConnectionString"] = Autheris.Tests.Common.Governance.GovernanceTestConnectionStrings.NonConnectingPostgreSql,
        });
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddAutherisGateway(configuration, environment);

        var descriptors = services.Where(d => d.ServiceType == typeof(TimeProvider)).ToList();

        descriptors.ShouldNotBeEmpty();
        descriptors.ShouldAllBe(d => ReferenceEquals(d.ImplementationInstance, TimeProvider.System));
    }
}
