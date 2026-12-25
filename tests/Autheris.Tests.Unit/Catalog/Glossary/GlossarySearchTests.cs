namespace Autheris.Tests.Unit.Catalog.Glossary;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Catalog.Glossary.GlossaryHarness;

public sealed class GlossarySearchTests
{
    private static readonly GlossaryConcept SalesOrder =
        Term("sales_order", "Sales order", alt: ["Customer order"], hidden: ["slsord"], definition: "An order placed by a customer.");

    private static readonly GlossaryConcept WorkOrder = Term("work_order", "Work order", GlossaryTermStatus.Confirmed);

    [Fact]
    public async Task A_table_is_found_by_the_labels_of_its_terms_and_the_hit_says_why()
    {
        var harness = await CreateAsync(
            [Table("t100", [Column("c1", "sales_order"), Column("c2")], granularity: "One row per order"), Table("t200", [Column("c1")], ["work_order"]), Table("t300", [Column("c1")])],
            [SalesOrder, WorkOrder]);

        var customer = (await harness.SearchAsync("customer")).Single();
        customer.TableIdentifier.TableName.ShouldBe("t100");
        customer.Granularity.ShouldBe("One row per order");
        var concept = customer.MatchedConcepts!.Single();
        (concept.Id, concept.Label, concept.Status, concept.MatchedLabel).ShouldBe(("sales_order", "Sales order", "proposed", "Customer order"));
        concept.Columns.ShouldBe(["c1"]);

        var order = await harness.SearchAsync("order");
        order.Select(h => h.TableIdentifier.TableName).ShouldBe(["t200", "t100"], "a term of the whole table weighs more than a term of a column");
        order.SelectMany(h => h.MatchedConcepts!).Select(c => c.Id).ShouldBe(["work_order", "sales_order"], "both meanings are named, so an agent can ask");
    }

    [Fact]
    public async Task A_technical_name_is_searched_and_never_shown()
    {
        var harness = await CreateAsync([Table("t100", [Column("c1", "sales_order")])], [SalesOrder]);

        var hit = (await harness.SearchAsync("slsord")).Single();

        hit.MatchedConcepts!.Single().MatchedLabel.ShouldBeNull();
        JsonSerializer.Serialize(hit).ShouldNotContain("slsord");
        JsonSerializer.Serialize(await harness.DescribeAsync("t100")).ShouldNotContain("slsord");
    }

    [Fact]
    public async Task Copies_become_one_hit_and_technical_tables_follow()
    {
        var harness = await CreateAsync(
            [
                Table("a_backup", [Column("c1")], ["sales_order"], role: "technical"),
                Table("orders_200", [Column("c1")], ["sales_order"], logical: "erp.orders", role: "variant"),
                Table("orders_100", [Column("c1")], ["sales_order"], logical: "erp.orders", role: "main"),
                Table("z_notes", [Column("c1")], ["sales_order"]),
            ],
            [SalesOrder]);

        var hits = await harness.SearchAsync("customer order");

        hits.Select(h => h.TableIdentifier.TableName).ShouldBe(["orders_100", "z_notes", "a_backup"], ignoreOrder: true);
        hits[^1].TableIdentifier.TableName.ShouldBe("a_backup");
        var main = hits.Single(h => h.TableIdentifier.TableName == "orders_100");
        (main.LogicalTable, main.TableRole).ShouldBe(("erp.orders", "main"));
        main.Variants!.ShouldBe([new TableVariant("warehouse.erp.orders_200", "orders_200", "variant")]);
        (await harness.SearchAsync("customer order", limit: 1)).Count.ShouldBe(1);
    }

    [Fact]
    public async Task Copies_without_a_logical_name_are_grouped_by_their_main_copy()
    {
        var harness = await CreateAsync(
            [Table("orders", [Column("c1")], ["sales_order"], role: "main"), Table("orders_copy", [Column("c1")], ["sales_order"], role: "copy", main: "orders")], [SalesOrder]);

        var hit = (await harness.SearchAsync("customer")).Single();

        (hit.TableIdentifier.TableName, hit.Variants!.Single().Dataset, hit.Variants!.Single().Role).ShouldBe(("orders", "warehouse.erp.orders_copy", "copy"));
    }

    [Fact]
    public async Task The_description_holds_terms_with_definitions_copies_and_granularity()
    {
        var harness = await CreateAsync(
            [
                Table("orders_100", [Column("c1", "sales_order"), Column("c2", "sales_order", "work_order")], ["work_order"], logical: "erp.orders", role: "main", granularity: "One row per order"),
                Table("orders_200", [Column("c1")], logical: "erp.orders", role: "variant"),
            ],
            [SalesOrder, WorkOrder]);

        var description = await harness.DescribeAsync("orders_100");

        var glossary = description.Glossary!;
        (glossary.Granularity, glossary.LogicalTable, glossary.TableRole).ShouldBe(("One row per order", "erp.orders", "main"));
        glossary.Variants.Single().Dataset.ShouldBe("warehouse.erp.orders_200");
        glossary.Terms.Select(t => (t.Id, t.Status, t.Definition, t.WholeTable, string.Join(',', t.Columns)))
            .ShouldBe([("work_order", "confirmed", null, true, "c2"), ("sales_order", "proposed", "An order placed by a customer.", false, "c1,c2")]);
        description.GlossaryNotice.ShouldNotBeNull();
        (await harness.DescribeAsync("orders_100", brief: true)).Glossary.ShouldBeNull();
    }

    [Fact]
    public void Labels_follow_the_language_and_fall_back_to_the_first_one()
    {
        var concept = new GlossaryConcept("x", GlossaryTermStatus.Proposed, new Dictionary<string, string> { ["de"] = "Auftrag", ["en"] = "Order" });
        var term = new DiscoveryTerm("x", "", "proposed", null, true, []) { Concept = concept };

        GlossaryView.Localize(term, "en-US").Label.ShouldBe("Order");
        GlossaryView.Localize(term, "fr").Label.ShouldBe("Auftrag");
        GlossaryView.Localize(term, null).Label.ShouldBe("Auftrag");
    }

    [Fact]
    public async Task A_removed_or_deprecated_term_stops_counting_before_the_index_is_rebuilt()
    {
        foreach (var next in new GlossaryConcept[][] { [WorkOrder], [WorkOrder, SalesOrder with { Status = GlossaryTermStatus.Deprecated }] })
        {
            var harness = await CreateAsync([Table("t100", [Column("c1", "sales_order")]), Table("t200", [Column("c1")], ["sales_order"])], [SalesOrder, WorkOrder]);
            (await harness.SearchAsync("customer")).Count.ShouldBe(2);

            (await harness.Provider.ReplaceAsync(new GlossaryDocument("main", "2", next), 1, "S-1")).ShouldBeTrue();

            (await harness.SearchAsync("customer")).ShouldBeEmpty();
            (await harness.DescribeAsync("t100")).Glossary?.Terms.ShouldBeEmpty();
        }
    }

    [Fact]
    public async Task The_provider_reads_the_glossary_once_per_generation_and_keeps_it_when_the_store_fails()
    {
        var harness = await CreateAsync([Table("t100", [Column("c1")], ["sales_order"])], [SalesOrder]);
        var loads = harness.Store.Loads;
        await harness.SearchAsync("customer");
        await harness.SearchAsync("customer");
        harness.Store.Loads.ShouldBe(loads);

        await harness.Provider.ReplaceAsync(new GlossaryDocument("main", "2", [SalesOrder, WorkOrder]), 1, "S-1");
        harness.Store.Fails = true;

        (await harness.Provider.GetAsync()).Knows("sales_order").ShouldBeTrue();
        harness.Store.Fails = false;
    }

    [Fact]
    public async Task A_change_of_another_replica_is_followed_at_once_with_an_event_and_after_the_poll_interval_without()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UnixEpoch);
        var store = new FakeGlossaryStore();
        using var bus = new OneChannelBus();
        using var following = new GlossaryProvider(store, NullLogger<GlossaryProvider>.Instance, time).Follow(bus);
        using var polling = new GlossaryProvider(store, NullLogger<GlossaryProvider>.Instance, time);
        (await following.GetAsync()).Knows("sales_order").ShouldBeFalse();
        (await polling.GetAsync()).Knows("sales_order").ShouldBeFalse();

        await store.ReplaceAsync(new GlossaryDocument("main", "1", [SalesOrder]), 0, "S-1", time.GetUtcNow());
        await bus.PublishAsync("any", new object());

        (await following.GetAsync()).Knows("sales_order").ShouldBeTrue();
        (await polling.GetAsync()).Knows("sales_order").ShouldBeFalse();
        time.Advance(GlossaryProvider.PollInterval);
        (await polling.GetAsync()).Knows("sales_order").ShouldBeTrue();
    }

    [Fact]
    public void A_binding_counts_only_with_its_approval_and_survives_another_source()
    {
        var concepts = new CatalogGlossary(2, [SalesOrder]);
        var claimed = new TableMetadata
        {
            Table = new Table { TableName = "t", SourceMeta = new Dictionary<string, string> { ["autheris.terms"] = "[\"sales_order\"]" } },
        };
        concepts.Attach([claimed])[0].Glossary.ShouldBeNull();

        var edits = new[]
        {
            new ReviewedTextEdit(null, ReviewedText.Terms, null, "[\"sales_order\"]", "p1"),
            new ReviewedTextEdit(null, ReviewedText.TableRole, null, "main", "p2"),
            new ReviewedTextEdit("c1", ReviewedText.Terms, null, "[\"sales_order\"]", "p3"),
        };
        var stored = new TableMetadata { Table = new Table { TableName = "t" }, Columns = [Column("c1")] };
        var approved = ReviewedCatalogTexts.Apply(stored, edits);
        var glossary = concepts.Attach([approved])[0].Glossary!;
        (glossary.TableTerms.Single().Id, glossary.Role, glossary.ColumnTerms["C1"].Single().Id).ShouldBe(("sales_order", GlossaryTableRole.Main, "sales_order"));

        // Another source keeps silent about the role and brings other terms: the approved values stay and the difference is on record.
        var other = new Dictionary<string, string> { ["autheris.terms"] = "[\"other\"]" };
        var incoming = new TableMetadata { Table = new Table { TableName = "t", SourceMeta = other }, Columns = [new TableColumn { ColumnName = "c1", Meta = other }] };
        var merged = ReviewedCatalogTexts.Keep(incoming.Table, approved.Table, incoming);
        (ReviewedCatalogTexts.Read(merged, ReviewedText.TableRole), ReviewedCatalogTexts.Read(merged, ReviewedText.Terms)).ShouldBe(("main", "[\"sales_order\"]"));
        ReviewedCatalogTexts.SourceTexts(merged.SourceMeta).ShouldBe(new Dictionary<ReviewedText, string> { [ReviewedText.Terms] = "[\"other\"]" });
        var column = ReviewedCatalogTexts.Keep([.. incoming.Columns], approved.Columns, incoming)[0];
        ReviewedCatalogTexts.Read(column, ReviewedText.Terms).ShouldBe("[\"sales_order\"]");
        ReviewedCatalogTexts.SourceTexts(column.Meta)[ReviewedText.Terms].ShouldBe("[\"other\"]");
        ReviewedCatalogTexts.IsRecordKey(column.Meta, "autheris.terms").ShouldBeTrue();
        ReviewedCatalogTexts.Compare(approved, edits[2]).ShouldBe(ReviewedTextState.InPlace);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_table_a_source_creates_has_no_binding_and_a_record_that_is_none_never_stops_the_catalog()
    {
        var concepts = new CatalogGlossary(2, [SalesOrder]);
        var claim = new Dictionary<string, string>
        {
            [ReviewedCatalogTexts.MarkerKey] = """{"Terms":"x","TableRole":"x"}""",
            ["autheris.terms"] = "[\"sales_order\"]",
            ["autheris.table_role"] = "main",
        };
        TableMetadata Incoming(Dictionary<string, string> meta) => new()
        {
            Table = new Table { TableName = "t", SourceMeta = meta },
            Columns = [new TableColumn { ColumnName = "c1", Meta = meta }],
        };

        var created = CatalogGovernanceRatchet.Merge(Incoming(claim), null);
        concepts.Attach([created])[0].Glossary.ShouldBeNull();
        var next = CatalogGovernanceRatchet.Merge(Incoming(claim), created);
        concepts.Attach([next])[0].Glossary.ShouldBeNull();
        (next.Table.SourceMeta ?? new Dictionary<string, string>()).ShouldBeEmpty();
        next.Columns[0].Meta.ShouldBeEmpty();

        foreach (var record in new[] { """{"Terms":"a","4":"b"}""", """{"4":"b"}""", "[]", "\ud800" })
        {
            concepts.Attach([Incoming(new Dictionary<string, string>(claim) { [ReviewedCatalogTexts.MarkerKey] = record })]).Count.ShouldBe(1);
        }
    }

    private sealed class OneChannelBus : IEventBus, IDisposable
    {
        private Func<object, Task>? _handler;

        public event Action? ConnectionRestored { add { } remove { } }

        public Task PublishAsync<T>(string channel, T message, CancellationToken ct = default) => _handler?.Invoke(message!) ?? Task.CompletedTask;

        public IDisposable Subscribe<T>(string channel, Func<T, Task> handler)
        {
            _handler = m => handler((T)m);
            return this;
        }

        public Task<long> IncrementCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(1L);

        public Task<long> GetCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(0L);

        public void Dispose() => _handler = null;
    }
}
