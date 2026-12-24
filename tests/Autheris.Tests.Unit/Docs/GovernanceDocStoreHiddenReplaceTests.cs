namespace Autheris.Tests.Unit.Docs;

using System;
using System.Threading.Tasks;
using Autheris.Application.Docs.Interfaces;
using Autheris.Application.Docs.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class GovernanceDocStoreHiddenReplaceTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task ReplacingAHiddenDocument_KeepsItOutOfSearchForReaders()
    {
        var repo = new InMemoryDocumentRepository();
        var search = new InMemoryDocSearchService();
        var store = new GovernanceDocStore(repo, search, new MarkdownDocIngestor(), NullLogger<GovernanceDocStore>.Instance, Options.Create(new DocsOptions()));
        var admin = new DocWriter(true, "S-ADMIN");
        DepositDocRequest Request(string body) => new("app", DocCategory.Guide, "Runbook", body, DocId: "runbook");
        var created = await store.CreateAsync(admin, Request("# Runbook\nzebrawordz first"));
        created.Success.ShouldBeTrue();
        await repo.SetDiscoveryHiddenAsync(new DocKey(false, "app", DocCategory.Guide, "runbook"), true, DateTimeOffset.UtcNow);

        var replaced = await store.ReplaceAsync(admin, Request("# Runbook\nzebrawordz second"), created.Version!.Value);

        replaced.Success.ShouldBeTrue();
        (await search.SearchAsync("zebrawordz", DocAccessScope.ForUser())).ShouldBeEmpty();
        (await repo.GetAsync(new DocKey(false, "app", DocCategory.Guide, "runbook")))!.DiscoveryHidden.ShouldBeTrue();
    }
}
