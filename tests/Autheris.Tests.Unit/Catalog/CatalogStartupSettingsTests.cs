namespace Autheris.Tests.Unit.Catalog;

using System.Linq;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>T-W0-11 (start-up diagnostics) for the deprecated catalog discovery flag.</summary>
[Trait("Category", "Security")]
public sealed class CatalogStartupSettingsTests
{
    private static ILogger Logger() => Substitute.For<ILogger>();

    private static (LogLevel Level, string Text)[] Logged(ILogger logger) =>
        logger.ReceivedCalls()
            .Where(c => c.GetMethodInfo().Name == "Log")
            .Select(c => ((LogLevel)c.GetArguments()[0]!, c.GetArguments()[2]!.ToString()!))
            .ToArray();

    [Fact]
    public void DeprecatedDiscoveryFlag_LogsOneWarning()
    {
        var logger = Logger();
        var options = new GatewayOptions
        {
            Catalog = new DataCatalogOptions { AllowAuthenticatedCatalogDiscovery = true }
        };

        GatewayStartupValidator.ReportCatalogSettings(options, logger);

        Logged(logger).Count(e => e.Level == LogLevel.Warning && e.Text.Contains("AllowAuthenticatedCatalogDiscovery")).ShouldBe(1);
    }

    [Fact]
    public void DefaultDiscoveryFlag_LogsNothing()
    {
        var logger = Logger();

        GatewayStartupValidator.ReportCatalogSettings(new GatewayOptions(), logger);

        Logged(logger).ShouldBeEmpty();
    }
}
