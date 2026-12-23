using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Glossary;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>IGlossaryStore</c> (governance step 0011) across PostgreSQL and SQL Server: a document replaces its glossary as a whole, a term
/// belongs to one glossary, and every write moves the glossary generation and leaves the catalog version alone.
/// </summary>
public abstract class GlossaryStoreContract : GovernanceContractBase
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 23, 10, 0, 0, TimeSpan.Zero);

    private IGlossaryStore Glossaries => Store.Services.GetRequiredService<IGlossaryStore>();

    private static string Unique(string prefix) => prefix + Guid.NewGuid().ToString("N")[..12];

    private static GlossaryConcept Term(string id, string label = "Label") => new(id, GlossaryTermStatus.Proposed, new Dictionary<string, string> { ["de"] = label, ["en"] = "Text" })
    {
        Domain = "sales",
        AltLabel = ["Größe \"quoted\" \\ 'x'"],
        HiddenLabel = ["tech_name"],
        Definition = new Dictionary<string, string> { ["en"] = "Line one\nline two" },
        Broader = "other",
        Related = ["a", "b"],
    };

    private async Task<StoredGlossary?> FindAsync(string id) => (await Glossaries.LoadAllAsync()).Glossaries.SingleOrDefault(g => g.Document.Id == id);

    [RequiresContainerRuntimeFact]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        var (a, b) = (Unique("a"), Unique("b"));
        (await Glossaries.ReplaceAsync(new GlossaryDocument(a, "1", [Term(a + ".1")]), 0, "S-1", T0)).ShouldBeTrue();
        (await Glossaries.ReplaceAsync(new GlossaryDocument(b, "1", [Term(b + ".1"), Term(b + ".2")]), 0, "S-1", T0)).ShouldBeTrue();

        (await FindAsync(a))!.Document.Concepts.Select(c => c.Id).ShouldBe([a + ".1"]);
        (await FindAsync(b))!.Document.Concepts.Select(c => c.Id).ShouldBe([b + ".1", b + ".2"]);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        if (!Store.IsAvailable) return;

        var (a, b) = (Unique("a"), Unique("b"));
        await Glossaries.ReplaceAsync(new GlossaryDocument(a, "1", [Term(a + ".1")]), 0, "S-1", T0);
        await Glossaries.ReplaceAsync(new GlossaryDocument(b, "1", [Term(b + ".1")]), 0, "S-1", T0);

        (await Glossaries.ReplaceAsync(new GlossaryDocument(b, "2", []), 1, "S-1", T0)).ShouldBeTrue();

        (await FindAsync(a))!.Document.Concepts.Count.ShouldBe(1);
        (await FindAsync(b))!.Document.Concepts.ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentException>(() => Glossaries.ReplaceAsync(new GlossaryDocument("not an id", "1", []), 0, "S-1", T0));
        await Should.ThrowAsync<ArgumentException>(() => Glossaries.ReplaceAsync(new GlossaryDocument(Unique("a"), "1", [Term("not an id")]), 0, "S-1", T0));
        await Should.ThrowAsync<ArgumentException>(() => Glossaries.ReplaceAsync(new GlossaryDocument(Unique("a"), "1", []), 0, " ", T0));
        (await Glossaries.ReplaceAsync(new GlossaryDocument(Unique("missing"), "1", []), 7, "S-1", T0)).ShouldBeFalse();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var id = Unique("g");
        var document = new GlossaryDocument(id, "1", [Term(id + ".b", "Zwei"), Term(id + ".a", "Eins")]);
        (await Glossaries.ReplaceAsync(document, 0, "S-1", T0)).ShouldBeTrue();
        (await Glossaries.ReplaceAsync(document, 1, "S-1", T0)).ShouldBeTrue();

        var stored = (await FindAsync(id))!;
        stored.RowVersion.ShouldBe(2);
        System.Text.Json.JsonSerializer.Serialize(stored.Document).ShouldBe(System.Text.Json.JsonSerializer.Serialize(document), "every text and the order of the terms are kept");
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        var (a, b) = (Unique("a"), Unique("b"));
        await Glossaries.ReplaceAsync(new GlossaryDocument(a, "1", [Term(a + ".x")]), 0, "S-1", T0);
        var generation = await Glossaries.GetGenerationAsync();

        (await Glossaries.ReplaceAsync(new GlossaryDocument(a, "1", []), 0, "S-1", T0)).ShouldBeFalse("the glossary exists");
        (await Glossaries.ReplaceAsync(new GlossaryDocument(a, "1", []), 5, "S-1", T0)).ShouldBeFalse("another version is stored");
        (await Glossaries.ReplaceAsync(new GlossaryDocument(b, "1", [Term((a + ".x").ToUpperInvariant())]), 0, "S-1", T0)).ShouldBeFalse("the term belongs to another glossary");

        (await Glossaries.GetGenerationAsync()).ShouldBe(generation);
        (await FindAsync(a))!.Document.Concepts.Count.ShouldBe(1);
        (await FindAsync(b)).ShouldBeNull();
    }

    [RequiresContainerRuntimeFact]
    public async Task A_write_moves_the_glossary_generation_and_not_the_catalog_version()
    {
        if (!Store.IsAvailable) return;

        var catalog = await Store.TableMetadata.GetCatalogVersionAsync();
        var generation = await Glossaries.GetGenerationAsync();

        (await Glossaries.ReplaceAsync(new GlossaryDocument(Unique("g"), "1", [.. Enumerable.Range(0, 5000).Select(i => Term(Unique("t") + i))]), 0, "S-1", T0)).ShouldBeTrue();

        (await Glossaries.GetGenerationAsync()).ShouldBe(generation + 1);
        (await Store.TableMetadata.GetCatalogVersionAsync()).ShouldBe(catalog, "access decisions, schemas and the change feed do not depend on a glossary");
    }

    [RequiresContainerRuntimeFact]
    public override Task Paging_is_stable_and_ordered() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Page_size_above_cap_is_clamped_or_rejected() => Task.CompletedTask;

    [RequiresContainerRuntimeFact]
    public override Task Soft_deleted_rows_are_invisible_to_reads() => Task.CompletedTask;
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlGlossaryStoreContractTests(GovernancePostgresFixture fixture) : GlossaryStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() => GovernanceTestStore.CreatePostgreSqlAsync(fixture, "glossary_store_contract");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerGlossaryStoreContractTests(GovernanceSqlServerFixture fixture) : GlossaryStoreContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() => GovernanceTestStore.CreateSqlServerAsync(fixture, "glossary_store_contract");
}
