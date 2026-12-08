using System;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Autheris.Application.Governance.Declarative;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Integration.Governance.Contract;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance;

/// <summary>
/// Pending manifest proposal listing of the inbox on PostgreSQL and SQL Server: tenant scoped, pending and unexpired only, summary columns only,
/// deterministic order and a clamped maximum.
/// </summary>
public abstract class ManifestProposalStoreListPendingTests : IAsyncLifetime
{
    private static readonly Sid Submitter = new("S-1-5-21-PENDING-IT");
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-06T12:00:00Z");

    private GovernanceTestStore _store = null!;

    protected abstract Task<GovernanceTestStore> CreateStoreAsync();

    public async Task InitializeAsync() => _store = await CreateStoreAsync().ConfigureAwait(false);

    public async Task DisposeAsync()
    {
        if (_store is not null)
        {
            await _store.DisposeAsync().ConfigureAwait(false);
        }
    }

    private IManifestProposalRepository Repo => _store.ManifestProposals;

    private static ManifestProposal NewProposal(TenantId tenant, string scope, DateTimeOffset submittedAt, DateTimeOffset? expiresAt = null) => new()
    {
        Id = Guid.NewGuid(),
        TenantId = tenant,
        ScopeName = scope,
        SubmittedBy = Submitter,
        SubmittedAt = submittedAt,
        ManifestJson = "{\"pruneMode\":\"False\",\"manifest\":{\"version\":\"1\",\"policies\":[]}}",
        DiffJson = "[]",
        StateHash = new string('a', 64),
        Status = ManifestProposalStatus.Pending,
        ExpiresAt = expiresAt ?? Now.AddDays(30)
    };

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task TenantScoped_SummaryColumnsOnly_PgAndSqlServer()
    {
        // SEC-1621-11
        if (!_store.IsAvailable) return;

        var own = NewProposal(_store.TenantA, "own-scope", Now);
        var foreign = NewProposal(_store.TenantB, "foreign-scope", Now);
        await Repo.CreateAsync(own);
        await Repo.CreateAsync(foreign);

        var listed = await Repo.ListPendingAsync(_store.TenantA, Now, 50);

        listed.ShouldHaveSingleItem().Id.ShouldBe(own.Id);
        (await Repo.ListPendingAsync(_store.TenantB, Now, 50)).ShouldHaveSingleItem().Id.ShouldBe(foreign.Id);
        typeof(ManifestProposalSummary).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(static p => p.Name)
            .ShouldNotContain(static n => n.Contains("Manifest", StringComparison.Ordinal) || n.Contains("Diff", StringComparison.Ordinal));
        await Should.ThrowAsync<ArgumentException>(() => Repo.ListPendingAsync(default, Now, 50));
    }

    [RequiresContainerRuntimeFact]
    public async Task OnlyPendingUnexpired_NewestFirst_ThenId_AndMaxIsClamped()
    {
        if (!_store.IsAvailable) return;

        var oldest = NewProposal(_store.TenantA, "scope-oldest", Now.AddHours(-3));
        var newest = NewProposal(_store.TenantA, "scope-newest", Now.AddHours(-1));
        var middle = NewProposal(_store.TenantA, "scope-middle", Now.AddHours(-2));
        var expired = NewProposal(_store.TenantA, "scope-expired", Now.AddHours(-4), Now.AddMinutes(-1));
        foreach (var proposal in new[] { oldest, newest, middle, expired })
        {
            await Repo.CreateAsync(proposal);
        }

        var decided = NewProposal(_store.TenantA, "scope-decided", Now);
        await Repo.CreateAsync(decided);
        (await Repo.TryTransitionAsync(_store.TenantA, decided.Id, ManifestProposalStatus.Pending, ManifestProposalStatus.Rejected, Submitter, Now, "no")).ShouldBeTrue();

        (await Repo.ListPendingAsync(_store.TenantA, Now, 50)).Select(static p => p.Id).ShouldBe([newest.Id, middle.Id, oldest.Id]);
        (await Repo.ListPendingAsync(_store.TenantA, Now, 2)).Select(static p => p.Id).ShouldBe([newest.Id, middle.Id]);
        (await Repo.ListPendingAsync(_store.TenantA, Now, int.MaxValue)).Count.ShouldBe(3);
        (await Repo.ListPendingAsync(_store.TenantA, Now, -1)).ShouldHaveSingleItem().Id.ShouldBe(newest.Id);
    }
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ListPending_AfterKey_PagesWithoutGapsOrDuplicates_TenantIsolated()
    {
        if (!_store.IsAvailable) return;

        // Equal submission times force the id tiebreak of the keyset predicate.
        var tied = Now.AddHours(-1);
        for (var i = 0; i < 5; i++)
        {
            await Repo.CreateAsync(NewProposal(_store.TenantA, $"keyset-tied-{i}", tied));
        }

        await Repo.CreateAsync(NewProposal(_store.TenantA, "keyset-newest", Now.AddMinutes(-5)));
        await Repo.CreateAsync(NewProposal(_store.TenantA, "keyset-oldest", Now.AddHours(-3)));
        var foreign = NewProposal(_store.TenantB, "keyset-foreign", Now.AddMinutes(-10));
        await Repo.CreateAsync(foreign);

        var all = await Repo.ListPendingAsync(_store.TenantA, Now, 50);
        var paged = new System.Collections.Generic.List<ManifestProposalSummary>();
        (DateTimeOffset SubmittedAt, Guid Id)? after = null;
        while (true)
        {
            var page = await Repo.ListPendingAsync(_store.TenantA, Now, 2, after);
            paged.AddRange(page);
            if (page.Count < 2)
            {
                break;
            }

            after = (page[^1].SubmittedAt, page[^1].Id);
        }

        paged.Select(static p => p.Id).ShouldBe(all.Select(static p => p.Id));
        paged.Select(static p => p.Id).Distinct().Count().ShouldBe(paged.Count);
        paged.Count.ShouldBe(7);
        paged.ShouldNotContain(p => p.Id == foreign.Id);

        // A cursor taken in tenant A never exposes tenant B rows (and the other way round for tenant B's own cursor).
        var foreignPage = await Repo.ListPendingAsync(_store.TenantB, Now, 50, (Now.AddDays(1), Guid.Empty));
        foreignPage.ShouldAllBe(p => p.Id == foreign.Id);
    }

}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlManifestProposalStoreListPendingTests(GovernancePostgresFixture fixture) : ManifestProposalStoreListPendingTests
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "manifest_proposal_list_pending");
}

[Collection(GovernanceSqlServerCollection.Name)]
public sealed class SqlServerManifestProposalStoreListPendingTests(GovernanceSqlServerFixture fixture) : ManifestProposalStoreListPendingTests
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "manifest_proposal_list_pending");
}
