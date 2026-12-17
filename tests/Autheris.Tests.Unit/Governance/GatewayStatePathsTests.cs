using Autheris.Tests.Common;
using System.ComponentModel.DataAnnotations;
using Autheris.Api.Extensions;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Audit;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance;

/// <summary>WP-ARC-B-13: one state directory for local gateway state such as the audit anchor; no governance connection string is derived from it.</summary>
[Trait("Category", "Security")]
public sealed class GatewayStatePathsTests
{
    private static IHostEnvironment Env(string name)
    {
        IHostEnvironment env = new TestHostEnvironment(name);
        return env;
    }

    private static GatewayStatePaths Paths(string environment, string directory = "./state") =>
        new(Options.Create(new StateOptions { StateDirectory = directory }), Env(environment));

    [Fact]
    public void StatePaths_ResolveRelativeToStateDirectory()
    {
        var paths = Paths("Production", "./some/state");

        paths.StateDirectory.ShouldBe(Path.GetFullPath("./some/state"));
    }

    [Fact]
    public void StatePaths_ResolveRelativeDirectoryAgainstTheContentRoot()
    {
        var env = Env("Production");
        env.ContentRootPath = "/srv/autheris";

        var paths = new GatewayStatePaths(Options.Create(new StateOptions { StateDirectory = "state" }), env);

        paths.StateDirectory.ShouldBe("/srv/autheris/state");
        new GatewayStatePaths(Options.Create(new StateOptions { StateDirectory = "/var/x" }), env).StateDirectory.ShouldBe("/var/x");
    }

    [Fact]
    public void StatePaths_NeverBuildAGovernanceConnectionString()
    {
        // The governance store is PostgreSQL or SQL Server with an explicit connection string; the former SQLite file and
        // in-memory connection string builders must not come back.
        var members = typeof(IGatewayStatePaths).GetMembers().Select(m => m.Name).ToArray();
        members.ShouldBe(["get_StateDirectory", "StateDirectory"], ignoreOrder: true);
        typeof(GatewayStatePaths).GetMembers().ShouldAllBe(m =>
            !m.Name.Contains("Governance", StringComparison.Ordinal) && !m.Name.Contains("ConnectionString", StringComparison.Ordinal));
    }

    [Fact]
    public void ExplicitChainAnchorPath_Wins()
    {
        var anchorPath = Path.Combine(Path.GetTempPath(), $"explicit-anchor-{Guid.NewGuid():N}.json");
        var options = new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { ConnectionString = string.Empty },
            Audit = new AuditOptions { ChainAnchorPath = anchorPath }
        };

        var store = AuditChainAnchorStoreFactory.CreateForGovernance(options, Env("Production"), Substitute.For<IKeyVaultSecretProvider>(), null, null, Paths("Production", "/var/state"));

        store.ShouldBeOfType<FileAuditChainAnchorStore>().FilePath.ShouldBe(Path.GetFullPath(anchorPath));
    }

    [Fact]
    public void ResolveDirectory_PrefersConfiguredThenFallback()
    {
        GatewayStatePaths.ResolveDirectory("/a", ".data").ShouldBe("/a");
        GatewayStatePaths.ResolveDirectory(null, ".data").ShouldBe(".data");
        GatewayStatePaths.ResolveDirectory("  ", ".data").ShouldBe(".data");
    }
}
