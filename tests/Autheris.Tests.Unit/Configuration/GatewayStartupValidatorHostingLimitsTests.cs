namespace Autheris.Tests.Unit.Configuration;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.IO;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

[Collection(GoldenConsoleCollection.Name)]
[Trait("Category", "Security")]
public sealed class GatewayStartupValidatorHostingLimitsTests
{
    [Fact]
    public void MaxHttp2StreamsPerConnection_DefaultsTo100()
    {
        new HostingLimitsOptions().MaxHttp2StreamsPerConnection.ShouldBe(100);
        new GatewayOptions().Hosting.MaxHttp2StreamsPerConnection.ShouldBe(100);
    }

    [Fact]
    public void ValidateHostingLimits_NullOptions_ThrowsArgumentNullException()
    {
        Should.Throw<ArgumentNullException>(() => GatewayStartupValidator.ValidateHostingLimits(null!));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(10001)]
    public void ValidateHostingLimits_OutOfRangeMaxHttp2StreamsPerConnection_ThrowsValidationException(int maxStreams)
    {
        var limits = new HostingLimitsOptions { MaxHttp2StreamsPerConnection = maxStreams };

        var ex = Should.Throw<ValidationException>(() =>
            GatewayStartupValidator.ValidateHostingLimits(limits, new TestHostEnvironment(Environments.Production)));

        ex.Message.ShouldContain(nameof(HostingLimitsOptions.MaxHttp2StreamsPerConnection));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(100)]
    [InlineData(10000)]
    public void ValidateHostingLimits_ValidMaxHttp2StreamsPerConnection_Passes(int maxStreams)
    {
        var limits = new HostingLimitsOptions
        {
            MaxConcurrentConnections = 1000,
            MaxHttp2StreamsPerConnection = maxStreams
        };

        Should.NotThrow(() =>
            GatewayStartupValidator.ValidateHostingLimits(limits, new TestHostEnvironment(Environments.Production)));
    }

    [Theory]
    [InlineData(1023L)]
    [InlineData(1_073_741_825L)]
    [InlineData(3_000_000_000L)]
    public void ValidateHostingLimits_OutOfRangeMaxRequestBodySizeBytes_ThrowsValidationException(long bodySizeBytes)
    {
        var limits = new HostingLimitsOptions { MaxRequestBodySizeBytes = bodySizeBytes };

        Should.Throw<ValidationException>(() =>
            GatewayStartupValidator.ValidateHostingLimits(limits, new TestHostEnvironment(Environments.Development)));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(1_000_001L)]
    public void ValidateHostingLimits_OutOfRangeMaxConcurrentUpgradedConnections_ThrowsValidationException(long upgraded)
    {
        var limits = new HostingLimitsOptions { MaxConcurrentUpgradedConnections = upgraded };

        Should.Throw<ValidationException>(() =>
            GatewayStartupValidator.ValidateHostingLimits(limits, new TestHostEnvironment(Environments.Development)));
    }

    [Theory]
    [InlineData(-1L)]
    [InlineData(10_000_001L)]
    public void ValidateHostingLimits_OutOfRangeMaxConcurrentConnections_ThrowsValidationException(long connections)
    {
        var limits = new HostingLimitsOptions { MaxConcurrentConnections = connections };

        Should.Throw<ValidationException>(() =>
            GatewayStartupValidator.ValidateHostingLimits(limits, new TestHostEnvironment(Environments.Development)));
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData(null)]
    public void ValidateHostingLimits_UnlimitedConnectionsOutsideDevelopment_LogsWarningWithoutThrowing(string? environmentName)
    {
        var logger = new RecordingLogger();
        IHostEnvironment? env = environmentName is null ? null : new TestHostEnvironment(environmentName);

        Should.NotThrow(() =>
            GatewayStartupValidator.ValidateHostingLimits(new HostingLimitsOptions { MaxConcurrentConnections = 0 }, env, logger));

        var warning = logger.Entries.ShouldHaveSingleItem();
        warning.Level.ShouldBe(LogLevel.Warning);
        warning.Message.ShouldContain("MaxConcurrentConnections");
        warning.Message.ShouldContain("edge proxy");
    }

    [Fact]
    public void ValidateHostingLimits_UnlimitedConnectionsInDevelopment_DoesNotWarn()
    {
        var logger = new RecordingLogger();

        Should.NotThrow(() =>
            GatewayStartupValidator.ValidateHostingLimits(
                new HostingLimitsOptions { MaxConcurrentConnections = 0 },
                new TestHostEnvironment(Environments.Development),
                logger));

        logger.Entries.ShouldBeEmpty();
    }

    [Fact]
    public void ValidateHostingLimits_ConfiguredConnectionCapOutsideDevelopment_DoesNotWarn()
    {
        var logger = new RecordingLogger();

        Should.NotThrow(() =>
            GatewayStartupValidator.ValidateHostingLimits(
                new HostingLimitsOptions { MaxConcurrentConnections = 1000 },
                new TestHostEnvironment(Environments.Production),
                logger));

        logger.Entries.ShouldBeEmpty();
    }

    [Fact]
    public void ValidateHostingLimits_UnlimitedConnectionsOutsideDevelopment_WithNullLogger_WritesWarningToConsole()
    {
        var originalOut = Console.Out;
        using var captured = new StringWriter();
        Console.SetOut(captured);
        try
        {
            GatewayStartupValidator.ValidateHostingLimits(
                new HostingLimitsOptions { MaxConcurrentConnections = 0 },
                new TestHostEnvironment(Environments.Production));
        }
        finally
        {
            Console.SetOut(originalOut);
        }

        var output = captured.ToString();
        output.ShouldContain("[Autheris] WARNING:");
        output.ShouldContain("MaxConcurrentConnections");
        output.ShouldContain("edge proxy");
    }

    [Fact]
    public void Program_ValidatesHostingLimitsBeforeConfigureKestrel_AndBindsMaxStreams()
    {
        var programPath = Path.Combine(FindRepoRoot(), "src", "Autheris.Api", "Program.cs");
        var program = File.ReadAllText(programPath);

        var bindIdx = program.IndexOf("Get<HostingLimitsOptions>()", StringComparison.Ordinal);
        var validateIdx = program.IndexOf("GatewayStartupValidator.ValidateHostingLimits(hostingLimits, builder.Environment);", StringComparison.Ordinal);
        var kestrelIdx = program.IndexOf("builder.WebHost.ConfigureKestrel(", StringComparison.Ordinal);
        var maxStreamsIdx = program.IndexOf("options.Limits.Http2.MaxStreamsPerConnection = hostingLimits.MaxHttp2StreamsPerConnection;", StringComparison.Ordinal);

        bindIdx.ShouldBeGreaterThan(-1);
        validateIdx.ShouldBeGreaterThan(bindIdx);
        kestrelIdx.ShouldBeGreaterThan(validateIdx);
        maxStreamsIdx.ShouldBeGreaterThan(kestrelIdx);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    private sealed class RecordingLogger : ILogger
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Entries.Add((logLevel, formatter(state, exception)));
        }
    }
}
