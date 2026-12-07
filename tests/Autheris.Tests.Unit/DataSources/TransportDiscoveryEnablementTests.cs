namespace Autheris.Tests.Unit.DataSources;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.DataSources;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Issue #1640 (SEC-1640-06): the service-layer discovery listing hides a table whose logical source is not enabled, and fails closed.</summary>
[Trait("Category", "Security")]
public sealed class TransportDiscoveryEnablementTests
{
    private static TableMetadata Row(string domain, string name, string? source = null) => new()
    {
        Identifier = new TableIdentifier(domain, "main", name),
        Table = new Table { Id = Guid.NewGuid(), TableName = name, SchemaName = "main", SourceName = source ?? domain, IsActive = true }
    };

    private static IDataSourceOptionsResolver Resolver(params string[] enabled) =>
        new HierarchicalDataSourceOptionsResolver(
            new DataSourceTransportGateTests.FixedMonitor<Autheris.Domain.Options.DataSources.DataSourceConfigurationOptions>(new()),
            DataSourceTransportGateTests.EnablingMonitor(enabled));

    [Fact]
    public void ApplyEnablement_HidesTablesOfSourcesThatAreNotEnabled_KeepsOrder()
    {
        var rows = new[] { Row("a", "t1"), Row("b", "t2"), Row("a", "t3") };

        var visible = TransportDiscoveryFilter.ApplyEnablement(Resolver("a"), rows);

        visible.Select(t => t.Identifier.TableName).ShouldBe(["t1", "t3"]);
    }

    [Fact]
    public void ApplyEnablement_JudgesTheLogicalSource_NotTheDomain()
    {
        var rows = new[] { Row("dom", "t1", source: "other") };

        TransportDiscoveryFilter.ApplyEnablement(Resolver("dom"), rows).ShouldBeEmpty();
        TransportDiscoveryFilter.ApplyEnablement(Resolver("other"), rows).Count.ShouldBe(1);
    }

    [Fact]
    public void ApplyEnablement_ResolverFailure_Hides()
    {
        var resolver = Substitute.For<IDataSourceOptionsResolver>();
        resolver.IsEnabled(Arg.Any<string>()).Returns(_ => throw new InvalidOperationException("boom"));

        TransportDiscoveryFilter.ApplyEnablement(resolver, [Row("a", "t1")]).ShouldBeEmpty();
    }

    [Fact]
    public void ApplyEnablement_BlankSource_Hides()
    {
        var blank = Row("a", "t1") with { Table = Row("a", "t1").Table with { SourceName = " " } };
        var noDomain = blank with { Identifier = new TableIdentifier("a", "main", "t1") };

        // a blank SourceName falls back to the domain, which is enabled
        TransportDiscoveryFilter.ApplyEnablement(Resolver("a"), [noDomain]).Count.ShouldBe(1);
        TransportDiscoveryFilter.ApplyEnablement(Resolver("zzz"), [noDomain]).ShouldBeEmpty();
    }

    [Fact]
    public void ApplyEnablement_NoAllowlist_OnlyTheDefaultSourceIsListed_CatalogEntriesNeverEnableASource()
    {
        var rows = new[] { Row("default", "t_default"), Row("pushed", "t_pushed") };

        TransportDiscoveryFilter.ApplyEnablement(Resolver(), rows).Select(t => t.Identifier.TableName).ShouldBe(["t_default"]);
    }

    [Fact]
    public void ApplyEnablement_ProductSourceIsExempt()
    {
        var product = Row(ProductSource.Name, "p1");

        TransportDiscoveryFilter.ApplyEnablement(Resolver(), [product]).Count.ShouldBe(1);
    }

    [Fact]
    public void ApplyEnablement_NoResolver_LeavesTheListUnfiltered()
    {
        var rows = new[] { Row("a", "t1") };

        TransportDiscoveryFilter.ApplyEnablement(null, rows).ShouldBeSameAs(rows);
    }
}
