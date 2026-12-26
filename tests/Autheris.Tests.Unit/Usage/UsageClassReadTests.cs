namespace Autheris.Tests.Unit.Usage;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Linq;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>The number of series for reads by the protection class depends on tables, kinds of callers and channels, never on the callers.</summary>
[Trait("Category", "Security")]
public sealed class UsageClassReadTests
{
    private static readonly string[] Marks =
    [
        .. from tableClass in new[] { "PUBLIC", "INTERNAL" }
           from caller in new[] { "EMPLOYEE_GROUP", "EMPLOYEE_TENANT", "GUEST", "APPLICATION", "AGENT", "NO_GROUP", "OTHER" }
           select $"CLASS:{tableClass}:{caller}"
    ];

    private static void Read(UsageAggregator aggregator, string user, DataSourceTransportFlags transport, string grantId, string table = "price_list") =>
        aggregator.Record(
            new UsageIdentity(new Sid(user), new HashSet<Sid>()), transport, new CallerContext(Application: "app-" + user, ClientId: "client-" + user), 1, 1, 200,
            [new UsageFact(new TableIdentifier("crm", "public", table), "crm", UsageOutcome.Allow, 1, true, 0, [new GrantRef(grantId, null, null)], default)]);

    [Fact]
    public void Series_do_not_grow_with_the_callers_and_carry_none()
    {
        var labels = new ConcurrentDictionary<string, bool>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = static (instrument, l) => { if (instrument == UsageDiagnostics.ClassReadCounter) { l.EnableMeasurementEvents(instrument); } };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) => labels[string.Join(',', tags.ToArray().Select(static t => $"{t.Key}={t.Value}"))] = true);
        listener.Start();
        var aggregator = new UsageAggregator();

        for (var user = 0; user < 300; user++)
        {
            foreach (var transport in Enum.GetValues<DataSourceTransportFlags>().Append((DataSourceTransportFlags)1024))
            {
                foreach (var mark in Marks)
                {
                    Read(aggregator, $"S-1-5-21-{user}", transport, mark);
                }
            }
        }

        // 2 classes, 7 kinds of callers, 6 channels and one for everything else
        var usage = aggregator.Swap();
        usage.GrantSeries.Count.ShouldBe(2 * 7 * 7);
        usage.GrantRefs.Count.ShouldBe(2 * 7 * 7);
        usage.GrantSeries.Keys.Count(static k => ProtectionClassReads.TryGetSeries(k.GrantId, out _)).ShouldBe(2 * 7 * 7);
        usage.GrantSeries.Where(static s => s.Key.GrantId.EndsWith(":OTHER:OTHER", StringComparison.Ordinal)).ShouldAllBe(static s => s.Value.Accesses == 300 * 3);
        labels.Count.ShouldBe(2 * 7 * 7);
        labels.Keys.ShouldContain("class=INTERNAL,caller=EMPLOYEE_GROUP,channel=REST");
    }

    [Fact]
    public void Tables_beyond_the_series_limit_share_one_series()
    {
        var aggregator = new UsageAggregator(Options.Create(new UsageAccountingOptions { MaxSeries = 10 }));

        for (var table = 0; table < 200; table++)
        {
            Read(aggregator, "S-1-5-21-1", DataSourceTransportFlags.Rest, "CLASS:INTERNAL:EMPLOYEE_GROUP", $"t{table}");
        }

        var usage = aggregator.Swap();
        usage.GrantSeries.Count.ShouldBe(11);
        usage.GrantSeries.Single(static s => s.Key.TableId == UsageAggregator.OtherTable).Value.Accesses.ShouldBe(190);
    }
}
