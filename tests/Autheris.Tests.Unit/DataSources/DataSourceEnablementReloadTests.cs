namespace Autheris.Tests.Unit.DataSources;

using System.Collections.Generic;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.DataSources;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// Hot reload of the data source allowlist through a real configuration reload (not a mocked monitor): a removal denies at once, an
/// addition enables without a restart and an invalid reload keeps the last good snapshot.
/// </summary>
[Trait("Category", "Security")]
public sealed class DataSourceEnablementReloadTests
{
    private const string Default = "main";

    /// <summary>A provider that raises its change token like a file watcher does after the file changed.</summary>
    private sealed class ReloadableProvider : ConfigurationProvider, IConfigurationSource
    {
        public IConfigurationProvider Build(IConfigurationBuilder builder) => this;

        public void Set(params string[] allowlist) => SetWithDefault(Default, allowlist);

        public void SetWithDefault(string defaultName, params string[] allowlist)
        {
            Data.Clear();
            Data["Gateway:WebSql:DefaultDataSourceName"] = defaultName;
            for (var i = 0; i < allowlist.Length; i++)
            {
                Data[$"Gateway:DataSources:Allowlist:{i}"] = allowlist[i];
            }

            OnReload();
        }
    }

    private static (ReloadableProvider Provider, ServiceProvider Services, IDataSourceOptionsResolver Resolver) Start(params string[] allowlist)
    {
        var provider = new ReloadableProvider();
        provider.Set(allowlist);
        var configuration = new ConfigurationBuilder().Add(provider).Build();
        var services = new ServiceCollection().AddLogging();
        services.AddDataSourceHierarchicalConfiguration(configuration);
        var sp = services.BuildServiceProvider();
        return (provider, sp, sp.GetRequiredService<IDataSourceOptionsResolver>());
    }

    // SEC-1640-08
    [Fact]
    public void RemovalAtRuntime_DeniesImmediately_WithRealConfigurationReload()
    {
        var (provider, sp, resolver) = Start("a_db", "b_db");
        using (sp)
        {
            resolver.IsEnabled("a_db").ShouldBeTrue();

            provider.Set("b_db");

            resolver.IsEnabled("a_db").ShouldBeFalse();
            resolver.IsEnabled("b_db").ShouldBeTrue();
            resolver.IsEnabled(Default).ShouldBeTrue();
        }
    }

    // SEC-1640-08
    [Fact]
    public void ReloadAddingSource_StaysDeniedUntilRestart()
    {
        var (provider, sp, resolver) = Start("a_db");
        using (sp)
        {
            provider.Set("a_db", "c_db");

            resolver.IsEnabled("c_db").ShouldBeFalse();
            resolver.IsEnabled("a_db").ShouldBeTrue();

            // a later removal still applies
            provider.Set("c_db");
            resolver.IsEnabled("a_db").ShouldBeFalse();
            resolver.IsEnabled("c_db").ShouldBeFalse();
        }
    }

    // SEC-1640-08
    [Fact]
    public void ReloadChangingDefault_HasNoEffect()
    {
        var (provider, sp, resolver) = Start("a_db");
        using (sp)
        {
            provider.SetWithDefault("other_default", "a_db");

            resolver.IsEnabled("other_default").ShouldBeFalse();
            resolver.IsEnabled(Default).ShouldBeTrue();
            resolver.IsEnabled("a_db").ShouldBeTrue();
        }
    }

    // SEC-1640-08
    [Theory]
    [InlineData("*")]
    [InlineData("a_*")]
    [InlineData("a_?")]
    public void InvalidReload_KeepsLastGoodSnapshot(string badEntry)
    {
        var (provider, sp, resolver) = Start("a_db", "b_db");
        using (sp)
        {
            var generation = resolver.Generation;

            // the bad entry rejects the whole reload: nothing is dropped and nothing is opened
            provider.Set("b_db", badEntry);

            resolver.IsEnabled("a_db").ShouldBeTrue();
            resolver.IsEnabled("b_db").ShouldBeTrue();
            resolver.IsEnabled(badEntry).ShouldBeFalse();

            // a later valid reload is applied again
            provider.Set("b_db");
            resolver.IsEnabled("a_db").ShouldBeFalse();
            resolver.Generation.ShouldBeGreaterThan(generation);
        }
    }

    // SEC-1640-08
    [Fact]
    public void OversizeEntryReload_KeepsLastGoodSnapshot()
    {
        var (provider, sp, resolver) = Start("a_db");
        using (sp)
        {
            provider.Set("a_db", new string('x', DataSourceEnablement.MaxNameLength + 1), "b_db");

            resolver.IsEnabled("a_db").ShouldBeTrue();
            resolver.IsEnabled("b_db").ShouldBeFalse();
        }
    }

    // SEC-1640-08
    [Fact]
    public void BlankEntryReload_IsSkippedAndAppliesTheRest()
    {
        var (provider, sp, resolver) = Start("a_db", "b_db");
        using (sp)
        {
            provider.Set("", "b_db");

            resolver.IsEnabled("a_db").ShouldBeFalse();
            resolver.IsEnabled("b_db").ShouldBeTrue();
            resolver.IsEnabled(" ").ShouldBeFalse();
        }
    }

    // SEC-1640-08
    [Fact]
    public void InvalidFirstSnapshot_EnablesNothing()
    {
        var (_, sp, resolver) = Start("*");
        using (sp)
        {
            resolver.IsEnabled("a_db").ShouldBeFalse();
            resolver.IsEnabled(Default).ShouldBeFalse();
        }
    }
}
