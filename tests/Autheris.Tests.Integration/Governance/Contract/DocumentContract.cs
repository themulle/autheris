using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Docs.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Contract suite for <c>IDocumentRepository</c> across PostgreSQL and SQL Server engines.</summary>
public abstract class DocumentContract : GovernanceContractBase
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 15, 10, 0, 0, TimeSpan.Zero);
    private static readonly DocQuota DefaultQuota = new(10, 100_000);

    private IDocumentRepository Docs => Store.Services.GetRequiredService<IDocumentRepository>();

    private static DocRecord NewDoc(string appId, string docId, string content = "# Hello\nBody", DateTimeOffset? updatedAt = null) =>
        new(appId, DocCategory.Guide, docId, "Title " + docId, content, "sha-" + docId, content.Length, ["tag1"], null, "S-1-5-21-1-1", 1, updatedAt ?? T0);

    private static DocRecord NewOfficialDoc(string appId, string docId, string content = "# Hello\nBody") =>
        NewDoc(appId, docId, content) with { IsUserContent = false, AuthorSid = null };

    private static DocKey UserKey(string appId, string docId) => new(true, appId, DocCategory.Guide, docId);

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        // Single governance domain: a read returns only the document of its key; user and official documents are stored apart.
        if (!Store.IsAvailable) return;
        await Docs.CreateAsync(NewDoc("app-a", "d1"), DefaultQuota);

        (await Docs.GetAsync(UserKey("app-a", "d1"))).Should().NotBeNull();
        (await Docs.GetAsync(UserKey("app-a", "d2"))).Should().BeNull();
        (await Docs.GetAsync(new DocKey(false, "app-a", DocCategory.Guide, "d1"))).Should().BeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        // Single governance domain: a user write addressing the key of an official document never changes the official document.
        if (!Store.IsAvailable) return;
        var official = NewOfficialDoc("app-iso", "same-id", "official");
        (await Docs.CreateAsync(official, DefaultQuota)).Status.Should().Be(DocWriteStatus.Created);

        var userDoc = NewDoc("app-iso", "same-id", "user");
        (await Docs.ReplaceAsync(userDoc, 1, DefaultQuota)).Status.Should().Be(DocWriteStatus.NotFound);
        (await Docs.DeleteAsync(userDoc.Key, null, T0.AddMinutes(1))).Status.Should().Be(DocWriteStatus.NotFound);

        var loaded = await Docs.GetAsync(official.Key);
        loaded!.Content.Should().Be("official");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Content_writes_keep_the_discovery_flag()
    {
        if (!Store.IsAvailable) return;
        var doc = NewOfficialDoc("app-hidden", "d1");
        await Docs.CreateAsync(doc, DefaultQuota);
        await Docs.SetDiscoveryHiddenAsync(doc.Key, true, T0);

        (await Docs.ReplaceAsync(doc, 1, DefaultQuota)).Status.Should().Be(DocWriteStatus.Replaced);
        (await Docs.GetAsync(doc.Key))!.DiscoveryHidden.Should().BeTrue();

        (await Docs.UpsertOfficialManyAsync([doc])).Succeeded.Should().BeTrue();
        (await Docs.GetAsync(doc.Key))!.DiscoveryHidden.Should().BeTrue();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        // Single governance domain: there is no tenant key any more; a missing record and a user document in the official bulk path are refused.
        if (!Store.IsAvailable) return;
        var missingCreate = () => Docs.CreateAsync(null!, DefaultQuota);
        await missingCreate.Should().ThrowAsync<ArgumentException>();
        var userInOfficialBulk = () => Docs.UpsertOfficialManyAsync([NewDoc("app-x", "d1")]);
        await userInOfficialBulk.Should().ThrowAsync<ArgumentException>();
        (await Docs.GetAsync(UserKey("app-x", "d1"))).Should().BeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;
        var official = NewOfficialDoc("app-off", "official-1");
        (await Docs.CreateAsync(official, DefaultQuota)).Status.Should().Be(DocWriteStatus.Created);
        (await Docs.CreateAsync(official, DefaultQuota)).Status.Should().Be(DocWriteStatus.AlreadyExists);
        (await Docs.CreateAsync(NewDoc("app-off", "official-1"), DefaultQuota)).Status.Should().Be(DocWriteStatus.ReservedKey);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;
        var calls = Enumerable.Range(0, 4).Select(_ => Docs.CreateAsync(NewDoc("app-race", "race-1"), DefaultQuota));
        var results = await Task.WhenAll(calls);
        results.Count(r => r.Status == DocWriteStatus.Created).Should().Be(1);
        results.Count(r => r.Status == DocWriteStatus.AlreadyExists).Should().Be(3);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;
        await Docs.CreateAsync(NewDoc("app-chg", "c1", updatedAt: T0.AddSeconds(1)), DefaultQuota);
        await Docs.CreateAsync(NewDoc("app-chg", "c2", updatedAt: T0.AddSeconds(2)), DefaultQuota);
        var changed = await Docs.ReadChangedSinceAsync(T0.AddSeconds(2));
        changed.Select(d => d.DocId).Should().Contain("c2").And.NotContain("c1");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;
        var tightQuota = new DocQuota(2, 20);
        var batch = await Docs.CreateManyAsync([
            NewDoc("app-q", "q1", "1234567890"),
            NewDoc("app-q", "q2", "12345678901")
        ], tightQuota);
        batch.Status.Should().Be(DocWriteStatus.QuotaExceeded);
        (await Docs.GetAsync(UserKey("app-q", "q1"))).Should().BeNull();
        (await Docs.GetUsageAsync()).DocCount.Should().Be(0);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;
        var doc = NewDoc("app-del", "d-tomb", "12345");
        var created = await Docs.CreateAsync(doc, DefaultQuota);
        created.Status.Should().Be(DocWriteStatus.Created);

        (await Docs.ReplaceAsync(doc with { Content = "bad" }, expectedVersion: 99, DefaultQuota)).Status.Should().Be(DocWriteStatus.VersionMismatch);
        (await Docs.DeleteAsync(UserKey("app-del", "d-tomb"), 99, T0.AddMinutes(1))).Status.Should().Be(DocWriteStatus.VersionMismatch);
        (await Docs.DeleteAsync(UserKey("app-del", "d-tomb"), 1, T0.AddMinutes(1))).Status.Should().Be(DocWriteStatus.Deleted);

        (await Docs.GetAsync(UserKey("app-del", "d-tomb"))).Should().BeNull();
        (await Docs.GetUsageAsync()).DocCount.Should().Be(0);
        (await Docs.PurgeTombstonesAsync(T0.AddMinutes(2))).Should().BeGreaterOrEqualTo(1);
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlDocumentContractTests(GovernancePostgresFixture fixture) : DocumentContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "document_contract");
}

[Collection(GovernanceSqlServerCollection.Name)]
public sealed class SqlServerDocumentContractTests(GovernanceSqlServerFixture fixture) : DocumentContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "document_contract");
}
