namespace Autheris.Tests.Unit.Configuration;

using Autheris.Api.Configuration;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

[Collection("GovernanceEnvOverride")]
[Trait("Category", "Security")]
public sealed class ProgramGuardOrderTests
{
    [Fact]
    public void Governance_guard_runs_before_service_registration()
    {
        var program = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Autheris.Api", "Program.cs"));
        var compositionFile = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Autheris.Api", "Extensions", "GatewayCompositionExtensions.cs"));

        // Program registers services only through the shared composition entry point
        var compose = program.IndexOf("builder.AddAutherisGateway(", StringComparison.Ordinal);
        compose.ShouldBeGreaterThan(-1);
        program.ShouldNotContain("builder.Services.");
        program[compose..].ShouldNotContain("builder.Configuration.Add");

        // inside the entry point the guards run before any service registration
        var composition = compositionFile[compositionFile.IndexOf("this IServiceCollection services,", StringComparison.Ordinal)..];
        var dev = composition.IndexOf("DevConfiguration.Apply(", StringComparison.Ordinal);
        var guard = composition.IndexOf("GovernanceProviderGuard.ThrowIfUnsupported(configuration, environment)", StringComparison.Ordinal);
        var unknownKeys = composition.IndexOf("UnknownGatewayKeyGuard.ThrowIfUnknownKeys(", StringComparison.Ordinal);
        var firstService = composition.IndexOf("services.AddGateway", StringComparison.Ordinal);

        dev.ShouldBeGreaterThan(-1);
        guard.ShouldBeGreaterThan(dev, "the guard must see the configuration after DevConfiguration.Apply");
        unknownKeys.ShouldBeGreaterThan(guard);
        firstService.ShouldBeGreaterThan(guard, "no service registration may read GovernanceDb before the guard");
        composition[..unknownKeys].ShouldNotContain("services.");
        composition.ShouldNotContain("configuration.Add");

        // the anchor assertion runs unconditionally after Build()
        var build = program.IndexOf("var app = builder.Build();", StringComparison.Ordinal);
        var assertion = program.IndexOf("GovernanceStartupAssertions.AssertAnchorStoreResolvable(app.Services);", StringComparison.Ordinal);
        build.ShouldBeGreaterThan(-1);
        assertion.ShouldBeGreaterThan(build);
        var lineStart = program.LastIndexOf('\n', assertion) + 1;
        program[lineStart..].TrimStart().ShouldStartWith("Autheris.Api.Extensions.DependencyInjection.GovernanceStartupAssertions", Case.Sensitive, "the assertion must be a top-level statement");
        var previousStatement = program[build..lineStart].TrimEnd().Split('\n')[^1].Trim();
        previousStatement.ShouldNotEndWith("{");
        previousStatement.ShouldNotStartWith("if");
    }

    [Fact]
    public void Governance_guard_sees_env_override()
    {
        using var env = new EnvVarScope(
            ("GovernanceDb__Provider", "Sqlite"),
            ("GovernanceDb__ConnectionString", "Host=localhost;Database=a;Username=u;Password=p"));

        var builder = new ConfigurationManager();
        // the shipped appsettings value sits below the environment variables
        builder.AddInMemoryCollection(new Dictionary<string, string?> { ["GovernanceDb:Provider"] = "PostgreSql" });
        builder.AddEnvironmentVariables();

        var ex = Should.Throw<InvalidOperationException>(() =>
            GovernanceProviderGuard.ThrowIfUnsupported(builder, new Env()));
        ex.Message.ShouldContain("OD-1");
    }

    private sealed class Env : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }
}

[CollectionDefinition("GovernanceEnvOverride", DisableParallelization = true)]
public sealed class GovernanceEnvOverrideCollectionDefinition;
