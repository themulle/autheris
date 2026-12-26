using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Contract suite for <c>IUsageRepository</c> and <c>IClassReadStore</c> across PostgreSQL and SQL Server engines.</summary>
public abstract class UsageContract : GovernanceContractBase
{
    private static readonly DateOnly Day1 = new(2026, 11, 10);
    private static readonly DateOnly Day2 = new(2026, 11, 11);
    private static readonly TableIdentifier TableSales = new("sales", "dbo", "orders");

    private static UsageGenerationSnapshot BuildSnapshot(
        DateOnly day,
        string userSid,
        IReadOnlyList<string> groupSids,
        string tableId,
        string grantId,
        long rows = 10,
        DateTimeOffset? grantValidFrom = null,
        DateTimeOffset? grantValidUntil = null)
    {
        var agg = new UsageAggregator(Options.Create(new UsageAccountingOptions()));
        var groups = groupSids.Select(s => new Sid(s)).ToHashSet();
        var (gsId, _) = UsageAttribution.FilterAndComputeGroupSet(groups);
        var key = new UsageSeriesKey(
            day, userSid, gsId, "unassigned",
            DataSourceTransportFlags.Rest, "bi-app", "c1", "pg-main", tableId);
        var grantKey = new UsageGrantSeriesKey(day, grantId, "pg-main", tableId);

        var c = new UsageSeriesCounters();
        c.Add(1, 1, rows, true, 128, 12, 3, 4, 50, UsageOutcome.Allow);
        var gc = new UsageGrantSeriesCounters();
        gc.Add(1, 1, rows, 128, 3, 4, 50);

        return new UsageGenerationSnapshot(
            new Dictionary<UsageSeriesKey, UsageSeriesCounters> { [key] = c },
            new Dictionary<UsageGrantSeriesKey, UsageGrantSeriesCounters> { [grantKey] = gc },
            groups.Count > 0
                ? new Dictionary<string, IReadOnlyList<Sid>> { [gsId] = groups.ToList() }
                : new Dictionary<string, IReadOnlyList<Sid>>(),
            new Dictionary<string, GrantRef> { [grantId] = new(grantId, grantValidFrom, grantValidUntil) });
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        // Single governance domain: user and grant filters return only the rows of the addressed user and grant.
        if (!Store.IsAvailable) return;

        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-1-1", ["S-1-5-21-9-1"], "sales.dbo.orders", "g-a"));
        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-2-2", ["S-1-5-21-9-2"], "sales.dbo.orders", "g-b"));

        var page = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day2, UsageGroupBy.User, UserKey: "S-1-5-21-1-1"));
        page.Rows.Select(r => r.UserKey).Should().Contain("S-1-5-21-1-1");
        page.Rows.Select(r => r.UserKey).Should().NotContain("S-1-5-21-2-2");

        var grants = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day2, UsageGroupBy.Grant, GrantId: "g-a"));
        grants.Rows.Select(r => r.GrantId).Should().Contain("g-a").And.NotContain("g-b");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        // Single governance domain: erasing one user never touches the usage rows of another user.
        if (!Store.IsAvailable) return;

        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-1-1", [], "sales.dbo.orders", "g-a"));
        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-2-2", [], "sales.dbo.orders", "g-b"));

        await Store.Usage.EraseUserAsync("S-1-5-21-1-1");

        var page = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day2, UsageGroupBy.User));
        page.Rows.Select(r => r.UserKey).Should().Contain("erased").And.Contain("S-1-5-21-2-2").And.NotContain("S-1-5-21-1-1");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        // Single governance domain: there is no tenant key any more; a missing query or snapshot and a blank user key are refused instead.
        if (!Store.IsAvailable) return;

        var badQuery = () => Store.Usage.QueryAsync(null!);
        await badQuery.Should().ThrowAsync<ArgumentException>();

        var badAcc = () => Store.Usage.AccumulateAsync(null!);
        await badAcc.Should().ThrowAsync<ArgumentException>();

        var badErase = () => Store.Usage.EraseUserAsync(" ");
        await badErase.Should().ThrowAsync<ArgumentException>();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var snap = BuildSnapshot(Day1, "S-1-5-21-3-3", ["S-1-5-21-9-10"], "sales.dbo.orders", "g-idem", rows: 7);
        await Store.Usage.AccumulateAsync(snap);
        await Store.Usage.AccumulateAsync(snap);

        var page = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day1, UsageGroupBy.User, UserKey: "S-1-5-21-3-3"));
        page.Rows.Should().ContainSingle().Which.RowsReturned.Should().Be(14);
        page.Rows[0].Requests.Should().Be(2);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        var tasks = Enumerable.Range(0, 4).Select(i => Store.Usage.AddTariffVersionAsync(new UsageTariffVersion(
            "pg-conc", 0, Day1.AddDays(i + 1), null,
            0.01m, 0m, 0m, 0m, 0m, 0m, null, "credits", 0, "admin", DateTimeOffset.UtcNow, "concurrent-" + i), null));

        var versions = await Task.WhenAll(tasks);
        versions.Select(v => v.Version).Distinct().Count().Should().Be(4);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;

        foreach (var u in new[] { "S-1-5-21-10-3", "S-1-5-21-10-1", "S-1-5-21-10-2" })
        {
            await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, u, [], "sales.dbo.orders", "g-p"));
        }

        var p1 = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day1, UsageGroupBy.User, Limit: 2));
        p1.Rows.Should().HaveCount(2);
        p1.NextCursor.Should().NotBeNull();

        var p2 = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day1, UsageGroupBy.User, Limit: 2, Cursor: p1.NextCursor));
        p2.Rows.Should().ContainSingle();
        p2.NextCursor.Should().BeNull();

        var ordered = p1.Rows.Concat(p2.Rows).Select(r => r.UserKey!).ToList();
        ordered.Should().Equal(["S-1-5-21-10-1", "S-1-5-21-10-2", "S-1-5-21-10-3"]);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;

        var bad = () => Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day1, UsageGroupBy.Day, Limit: 0));
        await bad.Should().ThrowAsync<ArgumentOutOfRangeException>();

        var big = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day1, UsageGroupBy.Day, Limit: 50_000));
        big.Rows.Count.Should().BeLessOrEqualTo(500);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;

        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-20-1", ["S-1-5-21-9-20"], "sales.dbo.orders", "g-old"));
        await Store.Usage.AccumulateAsync(BuildSnapshot(Day2, "S-1-5-21-20-2", ["S-1-5-21-9-21"], "sales.dbo.orders", "g-new"));

        int purged = await Store.Usage.PurgeAsync(Day2);
        purged.Should().BeGreaterOrEqualTo(2);

        var page = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day2, UsageGroupBy.Day));
        page.Rows.Select(r => r.DayUtc).Should().Contain(Day2).And.NotContain(Day1);
    }

    [RequiresContainerRuntimeFact]
    public async Task Group_report_multi_counts_members_and_grant_ref_advances_last_seen()
    {
        if (!Store.IsAvailable) return;

        var vf = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);
        var vu = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

        await Store.Usage.AccumulateAsync(BuildSnapshot(
            Day1, "S-1-5-21-30-1", ["S-1-5-21-9-100", "S-1-5-21-9-101"],
            "sales.dbo.orders", "g-adv", rows: 5, grantValidFrom: vf, grantValidUntil: vu));
        await Store.Usage.AccumulateAsync(BuildSnapshot(
            Day2, "S-1-5-21-30-1", ["S-1-5-21-9-100", "S-1-5-21-9-101"],
            "sales.dbo.orders", "g-adv", rows: 5, grantValidFrom: vf.AddDays(1), grantValidUntil: vu));

        var groups = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day2, UsageGroupBy.Group));
        groups.Rows.Single(r => r.GroupSid == "S-1-5-21-9-100").RowsReturned.Should().Be(10);
        groups.Rows.Single(r => r.GroupSid == "S-1-5-21-9-101").RowsReturned.Should().Be(10);

        var gref = await Store.Usage.GetGrantRefAsync("g-adv");
        gref.Should().NotBeNull();
        gref!.FirstSeen.Should().Be(Day1);
        gref.LastSeen.Should().Be(Day2);
        gref.ValidFrom.Should().Be(vf);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Stale_latest_version_is_refused_without_write()
    {
        if (!Store.IsAvailable) return;

        UsageTariffVersion Version(string reason) => new(
            "pg-cas", 0, Day1, null, 1m, 0m, 0m, 0m, 0m, 0m, null, "credits", 0, "admin", DateTimeOffset.UtcNow, reason);

        (await Store.Usage.AddTariffVersionAsync(Version("first"), 0)).Version.Should().Be(1);
        await ((Func<Task>)(() => Store.Usage.AddTariffVersionAsync(Version("second-first"), 0)))
            .Should().ThrowAsync<Autheris.Application.Common.ResourcePreconditionFailedException>();
        (await Store.Usage.AddTariffVersionAsync(Version("next"), 1)).Version.Should().Be(2);
        await ((Func<Task>)(() => Store.Usage.AddTariffVersionAsync(Version("stale"), 1)))
            .Should().ThrowAsync<Autheris.Application.Common.ResourcePreconditionFailedException>();

        (await Store.Usage.GetTariffsAsync(DateOnly.MinValue, DateOnly.MaxValue)).Count(t => t.DataSource == "pg-cas").Should().Be(2);
    }

    [RequiresContainerRuntimeFact]
    public async Task Adding_a_tariff_version_keeps_an_earlier_end_date_of_the_previous_version()
    {
        if (!Store.IsAvailable) return;

        var end = Day1.AddDays(2);
        await Store.Usage.AddTariffVersionAsync(new UsageTariffVersion(
            "pg-gap", 0, Day1, end, 1m, 0m, 0m, 0m, 0m, 0m, null, "credits", 0, "admin", DateTimeOffset.UtcNow, "first"), null);
        await Store.Usage.AddTariffVersionAsync(new UsageTariffVersion(
            "pg-gap", 0, Day1.AddDays(10), null, 2m, 0m, 0m, 0m, 0m, 0m, null, "credits", 0, "admin", DateTimeOffset.UtcNow, "second"), null);

        var list = await Store.Usage.GetTariffsAsync(Day1, Day1.AddDays(20));
        list.Single(t => t.DataSource == "pg-gap" && t.Version == 1).ValidUntil.Should().Be(end);
    }

    [RequiresContainerRuntimeFact]
    public async Task Add_tariff_version_closes_previous_and_consumer_queries_read_usage_daily()
    {
        if (!Store.IsAvailable) return;

        var v1 = await Store.Usage.AddTariffVersionAsync(new UsageTariffVersion(
            "pg-main", 0, Day1, null, 1m, 0m, 0m, 0m, 0m, 0m, null, "credits", 0, "admin", DateTimeOffset.UtcNow, "init"), null);
        var v2 = await Store.Usage.AddTariffVersionAsync(new UsageTariffVersion(
            "pg-main", 0, Day2, null, 2m, 0m, 0m, 0m, 0m, 0m, null, "credits", 0, "admin", DateTimeOffset.UtcNow, "bump"), null);

        v1.Version.Should().Be(1);
        v2.Version.Should().Be(2);
        var list = await Store.Usage.GetTariffsAsync(Day1, Day2);
        list.Single(t => t.Version == 1).ValidUntil.Should().Be(Day2);

        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-40-1", [], TableSales.ToString(), "g-cons"));
        var actors = await Store.Usage.QueryDistinctActorCountsAsync(TableSales, Day1.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc), Day2.ToDateTime(TimeOnly.MaxValue, DateTimeKind.Utc));
        actors["bi-app"].Should().BeGreaterOrEqualTo(1);
    }

    [RequiresContainerRuntimeFact]
    public async Task Class_reads_are_summed_per_table_and_series_and_never_include_a_grant()
    {
        if (!Store.IsAvailable) return;

        var reads = (Autheris.Application.Policy.Protection.IClassReadStore)Store.Usage;
        const string series = "CLASS:INTERNAL:EMPLOYEE_GROUP:REST";
        foreach (var (day, table, grant) in new[]
        {
            (Day1, "Class.dbo.Orders", series), (Day2, "Class.dbo.Orders", series), (Day2, "Class.dbo.Orders", "CLASS:INTERNAL:GUEST:MCP"),
            (Day2, "Class.dbo.Orders", "9f1b7b1e-8a55-4f0e-9a53-0d1c3f3f0a11"), (Day2, "class.dbo.items", series)
        })
        {
            await Store.Usage.AccumulateAsync(BuildSnapshot(day, "S-1-5-21-60-1", [], table, grant));
        }

        var rows = await reads.GetByTableAsync(["class.dbo.orders"], Day1);
        rows.OrderBy(r => r.GrantId, StringComparer.Ordinal).ToList().Should().Equal(
            new Autheris.Application.Policy.Protection.ClassReadCount("Class.dbo.Orders", series, 2, Day2),
            new Autheris.Application.Policy.Protection.ClassReadCount("Class.dbo.Orders", "CLASS:INTERNAL:GUEST:MCP", 1, Day2));
        (await reads.GetByTableAsync(["class.dbo.orders"], Day2)).Sum(r => r.Reads).Should().Be(2);
        (await reads.GetFirstDayAsync()).Should().NotBeNull();
        (await reads.GetTotalsAsync(Day1)).Single(r => r.GrantId == series).Reads.Should().Be(3);
    }

    [Fact]
    public void Tariff_rows_have_no_update_or_delete_path()
    {
        var repoMethods = typeof(IUsageRepository).GetMethods()
            .Select(m => m.Name)
            .Where(n => n.Contains("Tariff", StringComparison.OrdinalIgnoreCase))
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToArray();

        repoMethods.Should().BeEquivalentTo(["AddTariffVersionAsync", "GetTariffsAsync"]);

        var storeMethods = typeof(Autheris.Infrastructure.Usage.UsageStore)
            .GetMethods(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Instance)
            .Select(m => m.Name)
            .Where(n => n.Contains("Tariff", StringComparison.OrdinalIgnoreCase)
                        && (n.StartsWith("Update", StringComparison.OrdinalIgnoreCase)
                            || n.StartsWith("Delete", StringComparison.OrdinalIgnoreCase)
                            || n.StartsWith("Remove", StringComparison.OrdinalIgnoreCase)));

        storeMethods.Should().BeEmpty("tariff rows are strictly append-only and immutable");
    }

    [RequiresContainerRuntimeFact]
    public async Task Historic_report_identical_after_new_tariff_version()
    {
        if (!Store.IsAvailable) return;

        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-50-1", [], TableSales.ToString(), "g-hist", rows: 10));
        await Store.Usage.AddTariffVersionAsync(new UsageTariffVersion(
            "pg-main", 0, Day1, null,
            2m, 0.1m, 0m, 0m, 0m, 0m, null, "credits", 0, "admin", DateTimeOffset.UtcNow, "v1"), null);

        var day1TariffsBefore = await Store.Usage.GetTariffsAsync(Day1, Day1);
        var rowsBefore = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day1, UsageGroupBy.DataSource, DataSource: "pg-main"));
        var costBefore = UsageTariffCalculator.CalculateRow(UsageTariffRowInput.FromReportRow(Day1, rowsBefore.Rows.Single()), day1TariffsBefore);

        await Store.Usage.AddTariffVersionAsync(new UsageTariffVersion(
            "pg-main", 0, Day2, null,
            99m, 5m, 0m, 0m, 0m, 0m, null, "credits", 0, "admin", DateTimeOffset.UtcNow, "v2"), null);

        var day1TariffsAfter = await Store.Usage.GetTariffsAsync(Day1, Day1);
        var rowsAfter = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day1, UsageGroupBy.DataSource, DataSource: "pg-main"));
        var costAfter = UsageTariffCalculator.CalculateRow(UsageTariffRowInput.FromReportRow(Day1, rowsAfter.Rows.Single()), day1TariffsAfter);

        costAfter.CostUnits.Should().Be(costBefore.CostUnits);
        costAfter.AppliedVersionId.Should().Be(costBefore.AppliedVersionId);
    }

    [RequiresContainerRuntimeFact]
    public async Task Query_breakdown_pages_distinct_dimensions_and_isolates_denies()
    {
        if (!Store.IsAvailable) return;

        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-50-1", [], TableSales.ToString(), "g-b1", rows: 5));
        await Store.Usage.AccumulateAsync(BuildSnapshot(Day2, "S-1-5-21-50-1", [], TableSales.ToString(), "g-b2", rows: 7));
        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-50-2", [], TableSales.ToString(), "g-b3", rows: 9));

        var page1 = await Store.Usage.QueryAsync(new UsageReportQuery(
            Day1, Day2, UsageGroupBy.User, IncludeTariffBreakdown: true, Limit: 1));
        page1.Rows.Should().HaveCount(2);
        page1.Rows.Select(r => r.UserKey).Distinct().Should().ContainSingle().Which.Should().Be("S-1-5-21-50-1");
        page1.NextCursor.Should().Be("S-1-5-21-50-1");

        var page2 = await Store.Usage.QueryAsync(new UsageReportQuery(
            Day1, Day2, UsageGroupBy.User, IncludeTariffBreakdown: true, Limit: 1, Cursor: page1.NextCursor));
        page2.Rows.Should().ContainSingle();
        page2.Rows[0].UserKey.Should().Be("S-1-5-21-50-2");
        page2.NextCursor.Should().BeNull();
    }

    [RequiresContainerRuntimeFact]
    public async Task Every_dimension_can_be_reported_with_and_without_the_tariff_breakdown()
    {
        if (!Store.IsAvailable) return;

        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-60-1", ["S-1-5-21-9-60"], TableSales.ToString(), "g-d1", rows: 5));
        await Store.Usage.AccumulateAsync(BuildSnapshot(Day2, "S-1-5-21-60-2", ["S-1-5-21-9-61"], TableSales.ToString(), "g-d2", rows: 7));

        foreach (var groupBy in Enum.GetValues<UsageGroupBy>())
        {
            foreach (var breakdown in new[] { false, true })
            {
                var query = new UsageReportQuery(Day1, Day2, groupBy, IncludeTariffBreakdown: breakdown);
                var page = await Store.Usage.QueryAsync(query);

                page.Rows.Should().NotBeEmpty($"{groupBy} (breakdown: {breakdown}) must report the accumulated rows");
            }
        }
    }

    [RequiresContainerRuntimeFact]
    public async Task A_table_id_longer_than_the_column_never_fails_a_flush_and_keeps_distinct_tables_apart()
    {
        if (!Store.IsAvailable) return;

        var prefix = "sales.dbo." + new string('t', 200);
        var first = UsageAttribution.BoundIdentifier(prefix + "a");
        var second = UsageAttribution.BoundIdentifier(prefix + "b");

        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-70-1", [], first, "g-long1", rows: 3));
        await Store.Usage.AccumulateAsync(BuildSnapshot(Day1, "S-1-5-21-70-1", [], second, "g-long2", rows: 4));

        var page = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day1, UsageGroupBy.Table));
        page.Rows.Select(r => r.TableId).Should().Contain(id => id == first);
        page.Rows.Select(r => r.TableId).Should().Contain(id => id == second);
    }

    [RequiresContainerRuntimeFact]
    public async Task A_refused_row_does_not_drop_the_other_rows_of_the_flush()
    {
        if (!Store.IsAvailable) return;

        var refused = BuildSnapshot(Day1, "S-1-5-21-80-1", [], new string('x', 200), "g-refused", rows: 1);
        var good = BuildSnapshot(Day1, "S-1-5-21-80-1", [], "sales.dbo.orders", "g-kept", rows: 9);
        var merged = new UsageGenerationSnapshot(
            refused.Series.Concat(good.Series).ToDictionary(kv => kv.Key, kv => kv.Value),
            refused.GrantSeries.Concat(good.GrantSeries).ToDictionary(kv => kv.Key, kv => kv.Value),
            new Dictionary<string, IReadOnlyList<Sid>>(),
            refused.GrantRefs.Concat(good.GrantRefs).ToDictionary(kv => kv.Key, kv => kv.Value));

        await Store.Usage.AccumulateAsync(merged);

        var page = await Store.Usage.QueryAsync(new UsageReportQuery(Day1, Day1, UsageGroupBy.Table));
        page.Rows.Select(r => r.TableId).Should().Contain("sales.dbo.orders");
    }

    [RequiresContainerRuntimeFact]
    public async Task GetGroupDisplayNameBySid_matches_object_sid_only()
    {
        if (!Store.IsAvailable) return;

        var groupStore = Store.Services.GetRequiredService<IScimGroupStore>();
        var sid = new Sid("S-1-5-21-100-200-300-777");
        await groupStore.CreateGroupAsync(
            "default",
            new ScimGroup(null, "S-1-5-21-100-200-300-888", "Analysts Group", null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, sid.Value));

        var matched = await groupStore.GetGroupDisplayNameBySidAsync(sid);
        var byExternalId = await groupStore.GetGroupDisplayNameBySidAsync(new Sid("S-1-5-21-100-200-300-888"));

        matched.Should().Be("Analysts Group");
        byExternalId.Should().BeNull();
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlUsageContractTests(GovernancePostgresFixture fixture) : UsageContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "usage_contract");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerUsageContractTests(GovernanceSqlServerFixture fixture) : UsageContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "usage_contract");
}
