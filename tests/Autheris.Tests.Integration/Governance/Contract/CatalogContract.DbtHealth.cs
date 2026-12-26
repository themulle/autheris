using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary><c>IDbtHealthStore</c> (governance step 0013): the state is written beside the catalog settings and read with the metadata.</summary>
public abstract partial class CatalogContract
{
    [RequiresContainerRuntimeFact]
    public async Task Dbt_health_is_part_of_the_next_metadata_read_and_leaves_the_other_settings_alone()
    {
        if (!Store.IsAvailable) return;

        var dbt = Store.Services.GetRequiredService<IDbtHealthStore>();
        var failed = (await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("dbt_failed"))).Identifier;
        var healthy = (await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("dbt_healthy"))).Identifier;
        var unknown = new TableIdentifier("catalog", "dbo", "not_in_the_catalog");
        var at = new DateTimeOffset(2026, 12, 26, 9, 0, 0, TimeSpan.Zero);
        var settings = Store.Services.GetRequiredService<IDatasetSettingsRepository>();
        await settings.SetDatasetPrivacyAsync(failed, 7, null, AdminSid);

        var failure = new DbtTestFailure("not_null", failed.TableName, "id", "error", "3 rows with 'quotes' \\ and Größe", 3);
        await dbt.WriteHealthAsync(
        [
            new DbtHealthState(new TableIdentifier(failed.Domain, failed.Schema, failed.TableName.ToUpperInvariant()), DbtModelHealthStatus.Quarantined, [failure], at),
            new DbtHealthState(healthy, DbtModelHealthStatus.Degraded, [], at),
            new DbtHealthState(unknown, DbtModelHealthStatus.Quarantined, [], at)
        ]);

        var read = await Store.TableMetadata.GetTableMetadataAsync(failed);
        read!.Table.Quarantined.ShouldBeTrue();
        read.MinGroupSize.ShouldBe(7);
        (await Store.TableMetadata.GetTableMetadataAsync(healthy))!.Table.Quarantined.ShouldBeFalse();
        var states = await dbt.ReadHealthAsync();
        states.Single(s => s.Table == failed).ShouldSatisfyAllConditions(s => s.ActiveFailures.ShouldBe([failure]), s => s.LastEvaluatedAt.ShouldBe(at));
        states.ShouldNotContain(s => s.Table == unknown);

        // An import of the table keeps the state, and another setting is written without touching it.
        await Store.TableMetadata.UpsertTableMetadataAsync(read);
        await settings.SetDatasetDiscoveryAsync(failed, true, null, null, AdminSid);
        (await Store.TableMetadata.GetTableMetadataAsync(failed))!.Table.ShouldSatisfyAllConditions(t => t.Quarantined.ShouldBeTrue(), t => t.DiscoveryHidden.ShouldBeTrue());

        await dbt.ReplaceModelsAsync([new DbtModelTests("model.a.failed", failed, ["test.a.one", "test.a.two"]), new DbtModelTests("model.a.healthy", healthy, [])]);
        await dbt.ReplaceModelsAsync([new DbtModelTests("model.a.failed", failed, ["test.a.two"])]);
        (await dbt.ReadModelsAsync()).ShouldHaveSingleItem().Tests.ShouldBe(["test.a.two"]);

        await dbt.ClearHealthAsync(failed);
        (await Store.TableMetadata.GetTableMetadataAsync(failed))!.Table.Quarantined.ShouldBeFalse();
        (await dbt.ReadHealthAsync()).ShouldContain(s => s.Table == healthy);
        await dbt.ClearHealthAsync(null);
        (await dbt.ReadHealthAsync()).ShouldBeEmpty();
    }
}
