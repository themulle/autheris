namespace Autheris.Tests.Unit.Usage;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Options.DataSources;
using Shouldly;
using Xunit;

/// <summary>The usage columns hold 128 characters: a longer table or data source id is shortened with a digest suffix and never merged with another id.</summary>
public sealed class UsageLongIdentifierTests
{
    private static UsageFact Fact(TableIdentifier table, string dataSource = "pg-main") =>
        new(table, dataSource, UsageOutcome.Allow, Rows: 1, RowsMeasured: true, AnalysisCost: 0, Grants: [new GrantRef("g1", null, null)], Source: default);

    private static UsageGenerationSnapshot Record(params UsageFact[] facts)
    {
        var aggregator = new UsageAggregator();
        aggregator.Record(
            new UsageIdentity(new Sid("S-1-5-21-user"), new HashSet<Sid>()),
            DataSourceTransportFlags.Rest,
            caller: null,
            durationMs: 1,
            bytes: 1,
            statusCode: 200,
            facts: facts);
        return aggregator.Swap();
    }

    [Fact]
    public void ShortIdentifier_IsKeptAsIs()
    {
        var id = new string('a', UsageAttribution.MaxIdentifierLength);

        UsageAttribution.BoundIdentifier(id).ShouldBe(id);
    }

    [Fact]
    public void LongIdentifier_FitsTheColumn_IsStable_AndKeepsAReadablePrefix()
    {
        var id = "sales." + new string('x', 300);

        var bounded = UsageAttribution.BoundIdentifier(id);

        bounded.Length.ShouldBeLessThanOrEqualTo(UsageAttribution.MaxIdentifierLength);
        bounded.ShouldStartWith("sales.xxxx");
        UsageAttribution.BoundIdentifier(id).ShouldBe(bounded);
    }

    [Fact]
    public void TwoLongIdentifiersWithTheSamePrefix_DoNotShareAnId()
    {
        var prefix = new string('p', 200);

        UsageAttribution.BoundIdentifier(prefix + "one").ShouldNotBe(UsageAttribution.BoundIdentifier(prefix + "two"));
    }

    [Fact]
    public void FactWithALongTableId_IsRecordedUnderABoundedId_ForTheSeriesAndTheGrantSeries()
    {
        var longTable = new TableIdentifier("domain", "schema", new string('t', 256));

        var snapshot = Record(Fact(longTable));

        snapshot.Series.Keys.ShouldAllBe(k => k.TableId.Length <= UsageAttribution.MaxIdentifierLength);
        snapshot.GrantSeries.Keys.ShouldAllBe(k => k.TableId.Length <= UsageAttribution.MaxIdentifierLength);
        snapshot.Series.Keys.Single().TableId.ShouldBe(UsageAttribution.BoundIdentifier(longTable.ToString()));
    }

    [Fact]
    public void TwoLongTablesWithACommonPrefix_StayTwoSeries()
    {
        var first = new TableIdentifier("domain", "schema", new string('t', 200) + "a");
        var second = new TableIdentifier("domain", "schema", new string('t', 200) + "b");

        var snapshot = Record(Fact(first), Fact(second));

        snapshot.Series.Keys.Select(k => k.TableId).Distinct().Count().ShouldBe(2);
    }

    [Fact]
    public void LongDataSourceName_FitsTheColumn()
    {
        var snapshot = Record(Fact(new TableIdentifier("d", "s", "t"), dataSource: new string('d', 300)));

        snapshot.Series.Keys.Single().DataSource.Length.ShouldBeLessThanOrEqualTo(UsageAttribution.MaxIdentifierLength);
    }
}
