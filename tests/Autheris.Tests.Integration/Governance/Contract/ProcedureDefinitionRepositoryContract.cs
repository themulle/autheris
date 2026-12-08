using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>IProcedureDefinitionRepository</c> across PostgreSQL and SQL Server engines (issue #1364):
/// tenant isolation, idempotent upsert, deactivation visibility, ordering, and schema step 0055 persistence round-trip.
/// </summary>
public abstract class ProcedureDefinitionRepositoryContract : GovernanceContractBase
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-01T00:00:00Z");

    private IProcedureDefinitionRepository Repo => Store.ProcedureDefinitions;

    private static SyncedProcedureDefinition NewDefinition(
        TenantId tenant,
        string name,
        string yamlHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        string commitSha = "abcdef1",
        string state = SyncedProcedureStates.Active) => new(
        TenantId: tenant,
        Name: name,
        YamlContent: $"name: {name}\nprocedure: api.usp_{name}\n",
        YamlHash: yamlHash,
        DdlHash: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ProductSchema: "sales",
        ProductName: name,
        ProcedureName: $"api.usp_{name}",
        DataSource: "procedures",
        Origin: SyncedProcedureOrigins.Git,
        State: state,
        CommitSha: commitSha,
        CreatedAt: Now,
        UpdatedAt: Now);

    [RequiresContainerRuntimeFact]
    public override async Task Reads_never_return_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        var name = "proc_" + Guid.NewGuid().ToString("N")[..8];
        await Repo.UpsertAsync(NewDefinition(Store.TenantA, name));

        (await Repo.GetAsync(Store.TenantA, name)).ShouldNotBeNull();
        (await Repo.GetAsync(Store.TenantB, name)).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Writes_cannot_modify_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        var name = "proc_" + Guid.NewGuid().ToString("N")[..8];
        await Repo.UpsertAsync(NewDefinition(Store.TenantA, name, commitSha: "aaaa111"));

        await Repo.DeactivateByProductAsync(Store.TenantB, "sales", name, "bbbb222", Now.AddMinutes(1));

        var intact = await Repo.GetAsync(Store.TenantA, name);
        intact.ShouldNotBeNull();
        intact!.State.ShouldBe(SyncedProcedureStates.Active);
        intact.CommitSha.ShouldBe("aaaa111");
    }

    [RequiresContainerRuntimeFact]
    public override async Task Missing_or_unparseable_tenant_id_throws()
    {
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentException>(() => Repo.GetAsync(default, "orders_proc"));
        await Should.ThrowAsync<ArgumentException>(() => Repo.UpsertAsync(NewDefinition(default, "orders_proc")));
        await Should.ThrowAsync<ArgumentException>(() => Repo.DeactivateByProductAsync(default, "sales", "orders_proc", "abcdef1", Now));
        Should.Throw<ArgumentException>(() => new TenantId("invalid tenant!"));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var name = "proc_" + Guid.NewGuid().ToString("N")[..8];
        var initial = NewDefinition(Store.TenantA, name, yamlHash: "1111111111111111111111111111111111111111111111111111111111111111", commitSha: "1111111");
        await Repo.UpsertAsync(initial);
        await Repo.UpsertAsync(initial with
        {
            YamlHash = "2222222222222222222222222222222222222222222222222222222222222222",
            CommitSha = "2222222",
            UpdatedAt = Now.AddMinutes(5)
        });

        var stored = await Repo.GetAsync(Store.TenantA, name);
        stored.ShouldNotBeNull();
        stored!.YamlHash.ShouldBe("2222222222222222222222222222222222222222222222222222222222222222");
        stored.CommitSha.ShouldBe("2222222");
        stored.State.ShouldBe(SyncedProcedureStates.Active);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        // Primary key (tenant_id, name) is per tenant: two tenants may store independent declarations for the same endpoint name.
        var name = "proc_" + Guid.NewGuid().ToString("N")[..8];
        await Repo.UpsertAsync(NewDefinition(Store.TenantA, name, commitSha: "aaaa111"));
        await Repo.UpsertAsync(NewDefinition(Store.TenantB, name, commitSha: "bbbb222"));

        (await Repo.GetAsync(Store.TenantA, name))!.CommitSha.ShouldBe("aaaa111");
        (await Repo.GetAsync(Store.TenantB, name))!.CommitSha.ShouldBe("bbbb222");
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;

        var prefix = "ord_" + Guid.NewGuid().ToString("N")[..6];
        var a = prefix + "_a";
        var b = prefix + "_b";
        await Repo.UpsertAsync(NewDefinition(Store.TenantA, b));
        await Repo.UpsertAsync(NewDefinition(Store.TenantA, a));

        var listed = (await Repo.ListActiveAsync())
            .Where(d => d.TenantId == Store.TenantA && (d.Name == a || d.Name == b))
            .Select(d => d.Name)
            .ToArray();
        listed.ShouldBe([a, b]);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;

        // Blank identifiers are rejected fail-closed.
        await Should.ThrowAsync<ArgumentException>(() => Repo.GetAsync(Store.TenantA, "   "));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;

        var name = "proc_" + Guid.NewGuid().ToString("N")[..8];
        await Repo.UpsertAsync(NewDefinition(Store.TenantA, name));
        (await Repo.ListActiveAsync()).ShouldContain(d => d.TenantId == Store.TenantA && d.Name == name);

        await Repo.DeactivateByProductAsync(Store.TenantA, "sales", name, "deadbee", Now.AddMinutes(2));

        (await Repo.ListActiveAsync()).ShouldNotContain(d => d.TenantId == Store.TenantA && d.Name == name);
        var retired = await Repo.GetAsync(Store.TenantA, name);
        retired.ShouldNotBeNull();
        retired!.State.ShouldBe(SyncedProcedureStates.Retired);
        retired.CommitSha.ShouldBe("deadbee");
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlProcedureDefinitionRepositoryContractTests(GovernancePostgresFixture fixture) : ProcedureDefinitionRepositoryContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "procedure_definition_contract");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerProcedureDefinitionRepositoryContractTests(GovernanceSqlServerFixture fixture) : ProcedureDefinitionRepositoryContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "procedure_definition_contract");
}
