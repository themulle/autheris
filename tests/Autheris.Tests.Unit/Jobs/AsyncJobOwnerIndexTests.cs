namespace Autheris.Tests.Unit.Jobs;

using System;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>The per-owner job index that lets every replica list the caller's jobs; it never grants access on its own.</summary>
public sealed class AsyncJobOwnerIndexTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "autheris-jobindex-" + Guid.NewGuid().ToString("N"));
    private readonly FakeTimeProvider _time = new(DateTimeOffset.Parse("2026-12-01T10:00:00Z"));
    private readonly InMemoryClusterStateProvider _state;
    private readonly TenantId _tenant = new("t");

    public AsyncJobOwnerIndexTests()
    {
        Directory.CreateDirectory(_root);
        _state = new InMemoryClusterStateProvider(_time);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch { }
    }

    private AsyncQueryJobManager Node(string name) => new(
        new InMemoryAuditLogRepository(),
        environment: new TestHostEnvironment { ContentRootPath = Path.Combine(_root, name) },
        jobOptions: Options.Create(new AsyncJobOptions { ScratchDirectory = Path.Combine(_root, name, "scratch") }),
        clusterState: _state,
        topology: new ClusterStateTopology(ClusterStateMode.External),
        node: new AsyncJobNodeIdentity(),
        timeProvider: _time);

    private static ClaimsPrincipal User(string sid) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, sid), new Claim("sub", sid), new Claim("tenant_id", "t")], "Test"));

    [Fact]
    public async Task JobSubmittedOnNodeA_IsListedOnNodeB()
    {
        var a = Node("a");
        var b = Node("b");
        var job = await a.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), User("alice"), _tenant);

        var listed = await b.ListOwnJobsAsync(_tenant, "alice");

        listed.Select(j => j.JobId).ShouldBe([job.JobId]);
        listed[0].Query.ShouldBeEmpty();
        (await b.ListOwnJobsAsync(_tenant, "bob")).ShouldBeEmpty();
        (await b.ListOwnJobsAsync(new TenantId("other"), "alice")).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ForeignRecordInIndex_IsNeverListed()
    {
        var a = Node("a");
        var bobJob = await a.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), User("bob"), _tenant);

        // A planted or stale entry: alice's index names bob's job. The record check refuses it.
        await _state.SetAsync(AsyncQueryJobManager.OwnerIndexKey("t", "alice"), new AsyncJobOwnerIndex([bobJob.JobId, "not-a-guid"]), TimeSpan.FromHours(1));

        (await Node("b").ListOwnJobsAsync(_tenant, "alice")).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void IndexKey_HoldsNoRawOwnerAndIsTenantScoped()
    {
        var key = AsyncQueryJobManager.OwnerIndexKey("t", "S-1-5-21-1000-1000-1000-1001");

        key.ShouldNotContain("S-1-5-21");
        key.ShouldStartWith("asyncjobowner:t:");
        AsyncQueryJobManager.OwnerIndexKey("t", "s-1-5-21-1000-1000-1000-1001").ShouldBe(key);
        AsyncQueryJobManager.OwnerIndexKey("u", "S-1-5-21-1000-1000-1000-1001").ShouldNotBe(key);
    }

    [Fact]
    public async Task Index_KeepsTheNewestEntriesOnly()
    {
        var old = Enumerable.Range(0, AsyncQueryJobManager.MaxOwnerIndexEntries).Select(_ => Guid.NewGuid().ToString("D")).ToArray();
        var key = AsyncQueryJobManager.OwnerIndexKey("t", "alice");
        await _state.SetAsync(key, new AsyncJobOwnerIndex(old), TimeSpan.FromHours(1));

        var job = await Node("a").SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), User("alice"), _tenant);

        var index = await _state.GetAsync<AsyncJobOwnerIndex>(key);
        index.ShouldNotBeNull();
        index.JobIds.Count.ShouldBe(AsyncQueryJobManager.MaxOwnerIndexEntries);
        index.JobIds[0].ShouldBe(job.JobId);
        index.JobIds.ShouldNotContain(old[^1]);
    }

    [Fact]
    public async Task CancelTombstone_IsReflectedInTheList()
    {
        var a = Node("a");
        var b = Node("b");
        var job = await a.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), User("alice"), _tenant);

        (await b.CancelJobAsync(job.JobId, _tenant, "alice")).ShouldBeTrue();

        var listed = await Node("c").ListOwnJobsAsync(_tenant, "alice");
        listed.ShouldHaveSingleItem().State.ShouldBe(AsyncJobState.Cancelled);
    }
}
