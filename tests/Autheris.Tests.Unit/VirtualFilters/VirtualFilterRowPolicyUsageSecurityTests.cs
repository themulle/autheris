namespace Autheris.Tests.Unit.VirtualFilters;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.SingleApproval;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Shouldly;
using Xunit;

/// <summary>
/// A change of a virtual filter can never widen the writer's own access, also where the filter is a row policy of a consent (row scope or
/// write rule) or of an access profile: the lookup of those grants is part of the check and refuses the change when it fails.
/// </summary>
[Trait("Category", "Security")]
public sealed class VirtualFilterRowPolicyUsageSecurityTests
{
    private const string FilterName = "region_policy";
    private static readonly Sid Writer = new("S-1-5-21-FILTER-ADMIN");
    private const string WriterGroup = "S-1-5-21-WRITER-GROUP";

    private static VirtualFilterActor Actor(bool groupsKnown = true) =>
        new(Writer, IsSync: false, Roles: new HashSet<string>(["FilterAdmin"], StringComparer.OrdinalIgnoreCase),
            Groups: groupsKnown ? [WriterGroup] : null);

    private static (VirtualFilterAdministrationService Service, MemoryRepository Repo) Create(IRowPolicyUsageReader reader)
    {
        var repo = new MemoryRepository();
        return (new VirtualFilterAdministrationService(repo, NullAuditLogRepository.Instance, reader), repo);
    }

    private static async Task<(VirtualFilterAdministrationService Service, MemoryRepository Repo)> CreateWithFilterAsync(IRowPolicyUsageReader reader)
    {
        var created = Create(reader);
        await created.Service.SaveFilterAsync(VirtualFilterTestData.DavidFilter(FilterName), new VirtualFilterActor(new Sid("S-1-5-21-OTHER"), IsSync: true));
        return created;
    }

    private static VirtualFilter Changed(string name = FilterName, params string[] supersedes) =>
        VirtualFilterTestData.DavidFilter(name) with { Supersedes = supersedes };

    [Fact]
    public async Task SaveFilter_UsedAsRowScopeOfTheWritersOwnConsent_IsRefused()
    {
        var reader = new FakeRowPolicyUsageReader().Use(FilterName, Writer.Value);
        var (service, _) = await CreateWithFilterAsync(reader);

        var ex = await Should.ThrowAsync<SingleApprovalRefusedException>(() => service.SaveFilterAsync(Changed(), Actor()));
        ex.Code.ShouldBe("SelfWidening");
        reader.Lookups.ShouldContain(FilterName);
    }

    [Fact]
    public async Task SaveFilter_UsedByAConsentOfTheWritersGroup_IsRefused()
    {
        var reader = new FakeRowPolicyUsageReader().Use(FilterName, WriterGroup, RowPolicyGranteeKind.Group);
        var (service, _) = await CreateWithFilterAsync(reader);

        (await Should.ThrowAsync<SingleApprovalRefusedException>(() => service.SaveFilterAsync(Changed(), Actor())))
            .Code.ShouldBe("SelfWidening");
        (await Should.ThrowAsync<SingleApprovalRefusedException>(() => service.SaveFilterAsync(Changed(), Actor(groupsKnown: false))))
            .Code.ShouldBe("SelfWideningUnverifiable");
    }

    [Fact]
    public async Task SaveFilter_UsedByAnAccessProfileOfTheWritersRole_IsRefused()
    {
        var reader = new FakeRowPolicyUsageReader().Use(FilterName, "FilterAdmin", RowPolicyGranteeKind.Role);
        var (service, _) = await CreateWithFilterAsync(reader);

        (await Should.ThrowAsync<SingleApprovalRefusedException>(() => service.SaveFilterAsync(Changed(), Actor())))
            .Code.ShouldBe("SelfWidening");
    }

    [Fact]
    public async Task SaveFilter_UsedOnlyByOtherGrantees_IsAccepted()
    {
        var reader = new FakeRowPolicyUsageReader().Use(FilterName, "S-1-5-21-SOMEONE-ELSE").Use(FilterName, "S-1-5-21-OTHER-GROUP", RowPolicyGranteeKind.Group);
        var (service, repo) = await CreateWithFilterAsync(reader);

        await service.SaveFilterAsync(Changed(), Actor());
        (await repo.LoadSnapshotAsync()).Filters.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task SaveFilter_WhenTheLookupFails_IsRefusedAndNothingIsWritten()
    {
        var reader = new FakeRowPolicyUsageReader { Failure = new InvalidOperationException("store unavailable") };
        var (service, repo) = await CreateWithFilterAsync(reader);
        var before = (await repo.LoadSnapshotAsync()).Generation;

        (await Should.ThrowAsync<SingleApprovalRefusedException>(() => service.SaveFilterAsync(Changed(), Actor())))
            .Code.ShouldBe("SelfWideningUnverifiable");
        (await repo.LoadSnapshotAsync()).Generation.ShouldBe(before);
    }

    [Fact]
    public async Task DeleteFilter_UsedByTheWritersConsent_IsRefused()
    {
        var reader = new FakeRowPolicyUsageReader().Use(FilterName, Writer.Value);
        var (service, repo) = await CreateWithFilterAsync(reader);

        (await Should.ThrowAsync<SingleApprovalRefusedException>(() => service.DeleteFilterAsync(FilterName, Actor())))
            .Code.ShouldBe("SelfWidening");
        (await repo.LoadSnapshotAsync()).Filters.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task SaveFilter_ThatNewlySupersedesAFilterOfTheWritersConsent_IsRefused()
    {
        var reader = new FakeRowPolicyUsageReader().Use("narrow_policy", Writer.Value);
        var (service, _) = await CreateWithFilterAsync(reader);
        await service.SaveFilterAsync(VirtualFilterTestData.DavidFilter("narrow_policy"), new VirtualFilterActor(new Sid("S-1-5-21-OTHER"), IsSync: true));

        (await Should.ThrowAsync<SingleApprovalRefusedException>(
            () => service.SaveFilterAsync(Changed(FilterName, "narrow_policy"), Actor())))
            .Code.ShouldBe("SelfWidening");
    }

    [Fact]
    public async Task SyncWriter_IsNotSubjectToTheCheck()
    {
        var reader = new FakeRowPolicyUsageReader { Failure = new InvalidOperationException("store unavailable") };
        var (service, repo) = Create(reader);

        await service.SaveFilterAsync(VirtualFilterTestData.DavidFilter(FilterName), new VirtualFilterActor(new Sid("S-1-5-21-SYNC"), IsSync: true));
        (await repo.LoadSnapshotAsync()).Filters.ShouldHaveSingleItem();
        reader.Lookups.ShouldBeEmpty();
    }

    private sealed class MemoryRepository : IVirtualFilterRepository
    {
        private readonly List<VirtualFilter> _filters = [];
        private readonly List<VirtualFilterAccessProfile> _profiles = [];
        private long _generation = 1;

        public Task<VirtualFilterSnapshot> LoadSnapshotAsync(CancellationToken ct = default) =>
            Task.FromResult(new VirtualFilterSnapshot(_generation, _filters.ToList(), _profiles.ToList()));

        public Task<long> GetGenerationAsync(CancellationToken ct = default) => Task.FromResult(_generation);

        public Task ApplyAsync(VirtualFilterChangeSet changes, CancellationToken ct = default)
        {
            foreach (var f in changes.SaveFilters)
            {
                _filters.RemoveAll(x => x.Name == f.Name);
                _filters.Add(f);
            }

            foreach (var name in changes.DeleteFilters)
            {
                _filters.RemoveAll(x => x.Name == name);
            }

            _generation++;
            return Task.CompletedTask;
        }
    }
}
