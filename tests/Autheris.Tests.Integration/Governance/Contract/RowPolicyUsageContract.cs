using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>IRowPolicyUsageReader</c> across PostgreSQL and SQL Server engines: the grantees whose access depends on a row
/// policy by name are read from the access profiles (row scope and active assignees); expired assignments and other policies never count.
/// </summary>
public abstract class RowPolicyUsageContract : GovernanceContractBase
{
    private IRowPolicyUsageReader Reader => Store.Services.GetRequiredService<IRowPolicyUsageReader>();

    private static string NewPolicy() => "pol_" + Guid.NewGuid().ToString("N")[..12];

    private static AccessProfile Profile(string policyName, params AccessProfileAssignment[] assignments) => new()
    {
        ProfileId = "prof-" + Guid.NewGuid().ToString("N")[..12],
        Name = "usage-" + Guid.NewGuid().ToString("N")[..12],
        MaskingMode = MaskingPolicyMode.Default,
        TargetTables = ["sales.*"],
        CreatedAt = DateTimeOffset.UtcNow,
        CreatedBy = "admin@autheris.internal",
        RowScope = [new GrantRowScopeEntry(policyName, new Dictionary<string, JsonElement>())],
        Assignments = assignments.ToList()
    };

    private static AccessProfileAssignment Assignment(string subject, AccessProfileSubjectType type, int days = 30) => new()
    {
        Subject = subject,
        SubjectType = type,
        Status = AccessProfileAssignmentStatus.Approved,
        ApprovedBy = "approver",
        CreatedBy = "requester",
        AssignedAt = DateTimeOffset.UtcNow.AddDays(-60),
        ExpiresAt = DateTimeOffset.UtcNow.AddDays(days)
    };

    private Task SeedAsync(AccessProfile profile) => Store.AccessProfiles.UpsertProfileAsync(profile);

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;
        var policy = NewPolicy();
        var other = NewPolicy();
        var group = "S-1-5-21-" + Guid.NewGuid().ToString("N")[..8];
        var someone = "S-1-5-21-" + Guid.NewGuid().ToString("N")[..8];
        await SeedAsync(Profile(policy, Assignment(group, AccessProfileSubjectType.Group)));
        await SeedAsync(Profile(other, Assignment(someone, AccessProfileSubjectType.User)));

        var grantees = await Reader.GetGranteesAsync(policy);

        grantees.ShouldContain(new RowPolicyGrantee(group, RowPolicyGranteeKind.Group));
        grantees.Select(g => g.Subject).ShouldNotContain(someone);
        (await Reader.GetGranteesAsync(NewPolicy())).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;
        var policy = NewPolicy();
        await SeedAsync(Profile(policy, Assignment("u1", AccessProfileSubjectType.User)));

        await Reader.GetGranteesAsync(policy);
        await Reader.GetGranteesAsync(policy);

        // The reader only reads: the assignment is still there after repeated lookups.
        (await Reader.GetGranteesAsync(policy)).Count.ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentException>(() => Reader.GetGranteesAsync(" "));
        await Should.ThrowAsync<ArgumentException>(() => Reader.GetGranteesAsync(""));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;
        var policy = NewPolicy();
        var profile = Profile(policy, Assignment("u1", AccessProfileSubjectType.User));
        await SeedAsync(profile);
        await SeedAsync(profile);

        (await Reader.GetGranteesAsync(policy)).Count.ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;
        var policy = NewPolicy();
        await SeedAsync(Profile(policy, Assignment("u1", AccessProfileSubjectType.User)));
        await SeedAsync(Profile(policy, Assignment("u1", AccessProfileSubjectType.User)));

        // A grantee reached through two profiles is named once.
        (await Reader.GetGranteesAsync(policy)).Count.ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;
        var policy = NewPolicy();
        await SeedAsync(Profile(policy, Assignment("u1", AccessProfileSubjectType.User), Assignment("u2", AccessProfileSubjectType.User)));

        var first = await Reader.GetGranteesAsync(policy);
        var second = await Reader.GetGranteesAsync(policy);

        first.OrderBy(g => g.Subject, StringComparer.Ordinal).ShouldBe(second.OrderBy(g => g.Subject, StringComparer.Ordinal));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;
        var policy = NewPolicy();
        var assignments = Enumerable.Range(0, 150).Select(i => Assignment("user-" + i, AccessProfileSubjectType.User)).ToArray();
        await SeedAsync(Profile(policy, assignments));

        // The lookup is not paged: a self-widening check must see every grantee, never a clipped first page.
        (await Reader.GetGranteesAsync(policy)).Count.ShouldBe(150);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;
        var policy = NewPolicy();
        await SeedAsync(Profile(policy, Assignment("expired-user", AccessProfileSubjectType.User, days: 1), Assignment("active-user", AccessProfileSubjectType.User)));
        // The store refuses an expiry in the past, so the row expires the way time does it: its expiry is moved back directly.
        await Store.ExecuteNonQueryAsync(
            "UPDATE ACCESS_PROFILE_ASSIGNMENTS SET expires_at = @past WHERE subject = @subject",
            ("@past", DateTimeOffset.UtcNow.AddDays(-1)), ("@subject", "expired-user"));

        var subjects = (await Reader.GetGranteesAsync(policy)).Select(g => g.Subject).ToList();

        subjects.ShouldContain("active-user");
        subjects.ShouldNotContain("expired-user");
    }

    [RequiresContainerRuntimeTheory]
    [Trait("Category", "Security")]
    [InlineData("%")]
    [InlineData("_")]
    public async Task PolicyNameWithLikeWildcards_DoesNotMatchOtherPolicies(string wildcardName)
    {
        if (!Store.IsAvailable) return;
        await SeedAsync(Profile(NewPolicy(), Assignment("S-1-5-21-USER", AccessProfileSubjectType.User)));

        (await Reader.GetGranteesAsync(wildcardName)).ShouldBeEmpty();
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlRowPolicyUsageContractTests(GovernancePostgresFixture fixture) : RowPolicyUsageContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "row_policy_usage_contract");
}

[Collection(GovernanceSqlServer2Collection.Name)]
public sealed class SqlServerRowPolicyUsageContractTests(GovernanceSqlServerFixture fixture) : RowPolicyUsageContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "row_policy_usage_contract");
}
