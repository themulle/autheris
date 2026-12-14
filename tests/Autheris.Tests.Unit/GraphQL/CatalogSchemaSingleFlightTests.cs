using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.GraphQL.CatalogGraphQlChangeSignalTests;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// Issue #1872: at most one GraphQL catalog schema build at a time (a change found during a build waits for exactly one
/// follow-up), one rebuild per settled burst of catalog changes, and the switch that turns the catalog schema off.
/// </summary>
[Collection("CatalogRelation")]
public sealed class CatalogSchemaSingleFlightTests
{
    [Fact]
    public async Task ChangesDuringRunningBuild_NoSecondBuildUntilItFinished_ThenExactlyOneFollowUp()
    {
        using var h = new Harness(Tables(1));
        var warmup = new BlockingWarmup();
        await h.StartAsync(warmup);

        warmup.Block();
        h.Meta.SetTables(Tables(2));
        await h.PublishAsync();
        h.Time.Advance(CatalogGraphQlTypeModule.DefaultQuietPeriod);
        await warmup.Entered.Task.WaitAsync(Wait); // build 2 is in flight until its executor is reported

        // A timer check and a signalled (store-forced) check both find newer changes while the build runs.
        h.Meta.SetTables(Tables(3));
        (await h.Module.CheckForCatalogChangesAsync(fromTimer: false, forceFull: true)).ShouldBeTrue();
        h.Meta.SetTables(Tables(4));
        (await h.Module.CheckForCatalogChangesAsync(fromTimer: false, forceFull: true)).ShouldBeTrue();

        h.BuildsStarted.ShouldBe(2, "no build is raised while one is running");
        h.Module.HasRebuildAfterBuild.ShouldBeTrue();
        h.Log.Entries.Count(e => e.Message.Contains("while a schema build is running", StringComparison.Ordinal)).ShouldBe(1);
        (await h.StatusAsync()).ShouldBeFalse("the change waits for the running build");

        warmup.Release();
        await h.WaitForSchemaAsync(e => e.Schema.Types.ContainsName("sales_public_t3"));
        await WaitHelper.WaitUntil(() => h.BuildsFinished == 3, Wait);
        h.BuildsStarted.ShouldBe(3, "exactly one follow-up build for both changes");
        h.Module.HasRebuildAfterBuild.ShouldBeFalse();
        await WaitHelper.WaitUntil(h.StatusAsync, Wait);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestrictiveChangeDuringRunningBuild_IsAppliedByTheFollowUpBuild()
    {
        using var h = new Harness(Tables(3));
        var warmup = new BlockingWarmup();
        await h.StartAsync(warmup);

        warmup.Block();
        h.Meta.SetTables(Tables(4));
        await h.PublishAsync();
        h.Time.Advance(CatalogGraphQlTypeModule.DefaultQuietPeriod);
        await warmup.Entered.Task.WaitAsync(Wait);

        h.Meta.SetTables(Tables(1)); // restrictive: three tables are dropped while build 2 still exposes them
        (await h.Module.CheckForCatalogChangesAsync(fromTimer: false, forceFull: true)).ShouldBeTrue();
        h.BuildsStarted.ShouldBe(2, "even a restrictive change does not start a parallel build");
        (await h.StatusAsync()).ShouldBeFalse("the served schema is behind a restrictive change");

        warmup.Release();
        var executor = await h.WaitForSchemaAsync(e => !e.Schema.Types.ContainsName("sales_public_t1"));
        executor.Schema.Types.ContainsName("sales_public_t0").ShouldBeTrue();
        executor.Schema.Types.ContainsName("sales_public_t3").ShouldBeFalse();
        await WaitHelper.WaitUntil(() => h.BuildsFinished == 3, Wait);
        h.BuildsStarted.ShouldBe(3, "the follow-up runs right after the running build, without a quiet period");
        await WaitHelper.WaitUntil(h.StatusAsync, Wait);
    }

    [Fact]
    public async Task ChangeRevertedDuringRunningBuild_FollowUpCheckFindsNothing_NoExtraBuild()
    {
        using var h = new Harness(Tables(1));
        var warmup = new BlockingWarmup();
        await h.StartAsync(warmup);

        warmup.Block();
        h.Meta.SetTables(Tables(2));
        await h.PublishAsync();
        h.Time.Advance(CatalogGraphQlTypeModule.DefaultQuietPeriod);
        await warmup.Entered.Task.WaitAsync(Wait);

        h.Meta.SetTables(Tables(3));
        (await h.Module.CheckForCatalogChangesAsync(fromTimer: false, forceFull: true)).ShouldBeTrue();
        h.Meta.SetTables(Tables(2)); // back to what the running build serves
        (await h.Module.CheckForCatalogChangesAsync(fromTimer: false, forceFull: true)).ShouldBeFalse();
        h.Module.HasRebuildAfterBuild.ShouldBeTrue();
        var versionReads = h.Meta.VersionReads;

        warmup.Release();
        await WaitHelper.WaitUntil(() => h.BuildsFinished == 2, Wait);
        await WaitHelper.WaitUntil(() => h.Meta.VersionReads > versionReads, Wait, "the follow-up check reads the store after the build");
        await WaitHelper.WaitUntil(h.StatusAsync, Wait);
        h.Module.HasRebuildAfterBuild.ShouldBeFalse();
        h.BuildsStarted.ShouldBe(2, "a follow-up check that finds no difference builds nothing");
    }

    [Fact]
    public async Task SyncBurst_NoLeadingEdgeRebuild_OneRebuildAfterTheBurstSettles()
    {
        using var h = new Harness(Tables(1));
        await h.StartAsync();
        var reads = h.Meta.GetAllTablesCalls;

        // A dbt sync: one committed write every 2 s for 40 s.
        for (var i = 2; i <= 21; i++)
        {
            h.Meta.SetTables(Tables(i));
            await h.PublishAsync();
            h.Time.Advance(TimeSpan.FromSeconds(2));
        }

        h.Meta.GetAllTablesCalls.ShouldBe(reads, "nothing is checked or built while the sync is running");
        h.BuildsStarted.ShouldBe(1);

        h.Time.Advance(CatalogGraphQlTypeModule.DefaultQuietPeriod);
        await h.WaitForSchemaAsync(e => e.Schema.Types.ContainsName("sales_public_t20"));
        await WaitHelper.WaitUntil(() => h.BuildsFinished == 2, Wait);
        h.Meta.GetAllTablesCalls.ShouldBe(reads + 1, "one check for the whole sync");
        h.BuildsStarted.ShouldBe(2, "startup plus one rebuild for the whole sync");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NoCatalogTables_NoCatalogRead_NoBuildOnChangeOrTimer()
    {
        using var h = new Harness(
            Tables(2),
            refreshInterval: TimeSpan.FromSeconds(1),
            options: new GraphQLOptions { SchemaPartitioning = GraphQlSchemaPartitioningMode.NoCatalogTables });
        await h.StartAsync();

        var executor = await h.Provider!.GetExecutorAsync();
        executor.Schema.Types.ContainsName("sales_public_t0").ShouldBeFalse("no catalog table is exposed");
        executor.Schema.QueryType.Fields.Any(f => f.Name == "ping").ShouldBeTrue("the static root fields stay");
        h.Meta.GetAllTablesCalls.ShouldBe(0, "the catalog is never read");
        h.Bus.HandlerCount.ShouldBe(0, "catalog change events are not subscribed");

        h.Meta.SetTables(Tables(3));
        await h.PublishAsync();
        h.Module.SignalCatalogChanged();
        h.Time.Advance(TimeSpan.FromMinutes(10)); // quiet period, deferral cap and many refresh ticks
        (await h.Module.CheckForCatalogChangesAsync(fromTimer: false, forceFull: true)).ShouldBeFalse();
        await Task.Yield();

        h.Meta.GetAllTablesCalls.ShouldBe(0, "no check by event, signal, timer or direct call");
        h.Module.HasScheduledSignalCheck.ShouldBeFalse();
        h.BuildsStarted.ShouldBe(1, "only the executor's own startup build, without catalog types");
        (await h.Module.IsSchemaCurrentAsync()).ShouldBeTrue("a schema without catalog part is never behind the catalog");
    }
}
