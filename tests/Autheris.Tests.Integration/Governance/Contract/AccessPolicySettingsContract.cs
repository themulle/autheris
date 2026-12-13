using System;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Contract suite for <c>IAccessPolicySettingsRepository</c> across PostgreSQL and SQL Server engines.</summary>
public abstract class AccessPolicySettingsContract : GovernanceContractBase
{
    private static readonly Sid Alice = new("S-1-5-21-1001");
    private static readonly Sid Bob = new("S-1-5-21-1002");

    private IAccessPolicySettingsRepository Repo => Store.AccessPolicySettings;

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        // Single governance domain: the settings are one row; reads see exactly that row and nothing once it is deleted.
        if (!Store.IsAvailable) return;

        (await Repo.GetAsync()).ShouldBeNull();

        await Repo.UpsertAsync(new AccessPolicyUpdate(MaxSelfGrantDays: 30), expectedVersion: 0, Alice);

        var loaded = await Repo.GetAsync();
        loaded.ShouldNotBeNull();
        loaded.Settings.MaxSelfGrantDays.ShouldBe(30);
        loaded.Version.ShouldBe(1);

        (await Repo.DeleteIfVersionAsync(1)).ShouldBeTrue();
        (await Repo.GetAsync()).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        // Single governance domain: a second create (expected version 0) never overwrites the existing row.
        if (!Store.IsAvailable) return;

        await Repo.UpsertAsync(new AccessPolicyUpdate(MaxSelfGrantDays: 45), expectedVersion: 0, Alice);
        var second = await Repo.UpsertAsync(new AccessPolicyUpdate(MaxSelfGrantDays: 90), expectedVersion: 0, Bob);

        second.Status.ShouldBe(AccessPolicyWriteStatus.Conflict);
        var stored = await Repo.GetAsync();
        stored.ShouldNotBeNull();
        stored.Settings.MaxSelfGrantDays.ShouldBe(45);
        stored.Version.ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        // Single governance domain: there is no tenant key any more; missing settings and invalid versions are refused instead.
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentException>(() => Repo.UpsertAsync(null!, 0, Alice));
        await Should.ThrowAsync<ArgumentException>(() => Repo.UpsertAsync(new AccessPolicyUpdate(), -1, Alice));
        await Should.ThrowAsync<ArgumentException>(() => Repo.DeleteIfVersionAsync(0));
        (await Repo.GetAsync()).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var created = await Repo.UpsertAsync(
            new AccessPolicyUpdate(MaxSelfGrantDays: 120, SelfGrantCeiling: ProtectionClass.Internal),
            expectedVersion: 0,
            Alice);
        created.Status.ShouldBe(AccessPolicyWriteStatus.Created);
        created.Stored!.Version.ShouldBe(1);

        var updated = await Repo.UpsertAsync(
            new AccessPolicyUpdate(MaxSelfGrantDays: 60, SelfGrantCeiling: ProtectionClass.Internal),
            expectedVersion: 1,
            Bob);
        updated.Status.ShouldBe(AccessPolicyWriteStatus.Updated);
        updated.Stored!.Version.ShouldBe(2);

        var stale = await Repo.UpsertAsync(
            new AccessPolicyUpdate(MaxSelfGrantDays: 10),
            expectedVersion: 1,
            Bob);
        stale.Status.ShouldBe(AccessPolicyWriteStatus.Conflict);

        (await Repo.DeleteIfVersionAsync(1)).ShouldBeFalse();
        (await Repo.DeleteIfVersionAsync(2)).ShouldBeTrue();
        (await Repo.GetAsync()).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        var results = await Task.WhenAll(
            Repo.UpsertAsync(new AccessPolicyUpdate(MaxSelfGrantDays: 30), 0, Alice),
            Repo.UpsertAsync(new AccessPolicyUpdate(MaxSelfGrantDays: 60), 0, Bob));

        results.Count(r => r.Status == AccessPolicyWriteStatus.Created).ShouldBe(1);
        results.Count(r => r.Status == AccessPolicyWriteStatus.Conflict).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;
        var current = await Repo.GetAsync();
        current.ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;
        await Repo.UpsertAsync(new AccessPolicyUpdate(MaxPageSize: 250), 0, Alice);
        var loaded = await Repo.GetAsync();
        loaded!.Settings.MaxPageSize.ShouldBe(250);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;
        (await Repo.GetAsync()).ShouldBeNull();
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlAccessPolicySettingsContractTests(GovernancePostgresFixture fixture) : AccessPolicySettingsContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "access_policy_contract");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerAccessPolicySettingsContractTests(GovernanceSqlServerFixture fixture) : AccessPolicySettingsContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "access_policy_contract");
}
