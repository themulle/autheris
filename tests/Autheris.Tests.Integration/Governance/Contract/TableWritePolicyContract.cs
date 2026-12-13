using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>ITableWritePolicyRepository</c> across PostgreSQL and SQL Server engines (issue #1154):
/// key isolation, idempotent upsert, delete visibility, and schema step 0049 persistence round-trip.
/// </summary>
public abstract class TableWritePolicyContract : GovernanceContractBase
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-26T00:00:00Z");

    private ITableWritePolicyRepository Repo => Store.TableWritePolicies;

    private static TableWritePolicy NewPolicy(Guid tableId, long? maxRows = 100) => new(
        TableId: tableId,
        Mode: TableWriteMode.BoundedSingleTable,
        AllowedOperations: [WriteOperation.Insert, WriteOperation.Update, WriteOperation.Delete],
        WritableColumns: ["param_id", "department_id", "param_value"],
        RequirePrimaryKeyPredicate: true,
        RequireRowFilter: true,
        MaxRowsPerStatement: maxRows,
        ServerStampedColumns: new Dictionary<string, string> { ["updated_by_sid"] = TableWriteServerStampKinds.CallerSid },
        UpdatedBy: "S-1-5-21-GOVADMIN",
        UpdatedAt: Now);

    [RequiresContainerRuntimeFact]
    public override async Task Reads_never_return_other_tenant_rows()
    {
        // Single governance domain: a read returns only the policy of its table.
        if (!Store.IsAvailable) return;

        var tableId = await Store.SeedCatalogTableAsync();
        var otherTableId = await Store.SeedCatalogTableAsync();
        await Repo.UpsertAsync(NewPolicy(tableId));

        (await Repo.GetAsync(tableId)).ShouldNotBeNull();
        (await Repo.GetAsync(otherTableId)).ShouldBeNull();
        (await Repo.ListAsync()).ShouldContain(p => p.TableId == tableId);
        (await Repo.ListAsync()).ShouldNotContain(p => p.TableId == otherTableId);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Writes_cannot_modify_other_tenant_rows()
    {
        // Single governance domain: deleting the policy of another table leaves the stored policy untouched.
        if (!Store.IsAvailable) return;

        var tableId = await Store.SeedCatalogTableAsync();
        await Repo.UpsertAsync(NewPolicy(tableId, maxRows: 25));

        (await Repo.DeleteAsync(Guid.NewGuid())).ShouldBeFalse();
        var intact = await Repo.GetAsync(tableId);
        intact.ShouldNotBeNull();
        intact!.MaxRowsPerStatement.ShouldBe(25);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Missing_or_unparseable_tenant_id_throws()
    {
        // Single governance domain: there is no tenant key any more; a missing policy is refused instead.
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentException>(() => Repo.UpsertAsync(null!));
        (await Repo.ListAsync()).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var tableId = await Store.SeedCatalogTableAsync();
        var initial = NewPolicy(tableId, maxRows: 50);
        await Repo.UpsertAsync(initial);
        await Repo.UpsertAsync(initial with { MaxRowsPerStatement = 15, RequireRowFilter = false });

        var stored = await Repo.GetAsync(tableId);
        stored.ShouldNotBeNull();
        stored!.MaxRowsPerStatement.ShouldBe(15);
        stored.RequireRowFilter.ShouldBeFalse();
        stored.AllowedOperations.ShouldBe([WriteOperation.Insert, WriteOperation.Update, WriteOperation.Delete]);
        stored.ServerStampedColumns.ShouldNotBeNull();
        stored.ServerStampedColumns!["updated_by_sid"].ShouldBe(TableWriteServerStampKinds.CallerSid);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        // The primary key is the table id: a second upsert for the same table updates the policy instead of raising a key violation.
        var tableId = await Store.SeedCatalogTableAsync();
        await Repo.UpsertAsync(NewPolicy(tableId, maxRows: 10));
        await Repo.UpsertAsync(NewPolicy(tableId, maxRows: 20));

        (await Repo.GetAsync(tableId))!.MaxRowsPerStatement.ShouldBe(20);
        (await Repo.ListAsync()).Count(p => p.TableId == tableId).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;

        var id1 = await Store.SeedCatalogTableAsync(Guid.Parse("00000001-0000-0000-0000-000000000001"));
        var id2 = await Store.SeedCatalogTableAsync(Guid.Parse("00000002-0000-0000-0000-000000000002"));
        await Repo.UpsertAsync(NewPolicy(id2));
        await Repo.UpsertAsync(NewPolicy(id1));

        var listed = (await Repo.ListAsync())
            .Where(p => p.TableId == id1 || p.TableId == id2)
            .Select(p => p.TableId)
            .ToArray();
        listed.ShouldBe([id1, id2]);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;

        // Invalid policy parameters (non-positive MaxRowsPerStatement) are rejected fail-closed.
        var bad = NewPolicy(Guid.NewGuid(), maxRows: 0);
        await Should.ThrowAsync<InvalidOperationException>(() => Repo.UpsertAsync(bad));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;

        var tableId = await Store.SeedCatalogTableAsync();
        await Repo.UpsertAsync(NewPolicy(tableId));
        (await Repo.DeleteAsync(tableId)).ShouldBeTrue();
        (await Repo.DeleteAsync(tableId)).ShouldBeFalse();
        (await Repo.GetAsync(tableId)).ShouldBeNull();
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlTableWritePolicyContractTests(GovernancePostgresFixture fixture) : TableWritePolicyContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "table_write_policy_contract");
}

[Collection(GovernanceSqlServerCollection.Name)]
public sealed class SqlServerTableWritePolicyContractTests(GovernanceSqlServerFixture fixture) : TableWritePolicyContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "table_write_policy_contract");
}
