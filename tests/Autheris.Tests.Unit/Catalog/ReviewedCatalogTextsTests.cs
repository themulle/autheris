using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

/// <summary>Texts a person approved: how they are compared and stored, and that an automatic source neither replaces nor clears them.</summary>
[Trait("Category", "Security")]
public sealed class ReviewedCatalogTextsTests
{
    private static readonly TableIdentifier Id = new("d", "s", "t");
    private static readonly CatalogWriteIntent Dbt = new() { IncomingOwnsModelIdentity = true, IncomingDecidesNonPersonal = true };

    private static TableMetadata Stored(string? title = "Old", string? columnTitle = null) => new()
    {
        Identifier = Id,
        Table = new Table { Id = Guid.NewGuid(), SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = title!, Description = "Old text", IsActive = true, SourceMeta = new Dictionary<string, string> { ["team"] = "x" } },
        Columns =
        [
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "a", DataType = "int", DisplayName = columnTitle, Meta = new Dictionary<string, string> { ["search_terms"] = "[\"dbt term\"]" } },
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "b", DataType = "int", DisplayName = "B" }
        ]
    };

    /// <summary>The state after an approval was written: the changed columns replace the stored ones, the others stay.</summary>
    private static TableMetadata Approve(TableMetadata stored, params ReviewedTextEdit[] edits)
    {
        var written = ReviewedCatalogTexts.Apply(stored, edits);
        return written with { Columns = [.. stored.Columns.Select(c => written.Columns.FirstOrDefault(w => w.ColumnName == c.ColumnName) ?? c)] };
    }

    private static TableMetadata DbtWrite(TableMetadata stored, string title, string? description, IReadOnlyDictionary<string, string>? meta = null) => new()
    {
        Identifier = Id,
        Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = title, Description = description, IsActive = true, SourceMeta = meta },
        Columns = [.. stored.Columns.Select(c => new TableColumn { ColumnName = c.ColumnName, DataType = "int", DisplayName = "dbt " + c.ColumnName, Description = "dbt", Meta = new Dictionary<string, string> { ["search_terms"] = "[\"dbt term\"]" } })],
        WriteIntent = Dbt
    };

    [Theory]
    [InlineData("Old", ReviewedTextState.AsExpected)]
    [InlineData("New", ReviewedTextState.InPlace)]
    [InlineData("new", ReviewedTextState.Changed)]
    [InlineData("Somebody else", ReviewedTextState.Changed)]
    public void A_text_is_compared_exactly_with_the_expected_and_the_approved_value(string current, ReviewedTextState expected)
    {
        ReviewedCatalogTexts.Compare(Stored(current), new ReviewedTextEdit(null, ReviewedText.DisplayName, "Old", "New", "p1")).ShouldBe(expected);
    }

    [Fact]
    public void A_missing_text_equals_no_expected_value_and_a_missing_column_is_reported()
    {
        ReviewedCatalogTexts.Compare(Stored(), new ReviewedTextEdit(null, ReviewedText.Granularity, null, "One row per day", "p1")).ShouldBe(ReviewedTextState.AsExpected);
        ReviewedCatalogTexts.Compare(Stored(), new ReviewedTextEdit("A", ReviewedText.DisplayName, null, "Title", "p1")).ShouldBe(ReviewedTextState.AsExpected);
        ReviewedCatalogTexts.Compare(Stored(), new ReviewedTextEdit("zz", ReviewedText.DisplayName, null, "Title", "p1")).ShouldBe(ReviewedTextState.ColumnMissing);
    }

    [Theory]
    [InlineData(ReviewedCatalogTexts.MarkerKey)]
    [InlineData("AUTHERIS.Reviewed_Texts")]
    [InlineData(ReviewedCatalogTexts.SourceTextsKey)]
    [InlineData("autheris.terms")]
    [InlineData("autheris.logical_table")]
    [InlineData("Autheris.Table_Role")]
    [InlineData("autheris.main_table")]
    public void A_table_that_is_not_stored_yet_starts_without_a_record_of_approvals(string key)
    {
        var record = new Dictionary<string, string> { [key] = "{\"DisplayName\":\"p1\",\"Description\":\"p1\"}", ["team"] = "x" };
        var incoming = DbtWrite(Stored(), "dbt", "dbt text", record);
        incoming = incoming with { Columns = [new TableColumn { ColumnName = "a", DataType = "int", Description = "first", Meta = record }, new TableColumn { ColumnName = "b", DataType = "int" }] };

        var created = CatalogGovernanceRatchet.Merge(incoming, null);

        created.Table.SourceMeta.ShouldBe(new Dictionary<string, string> { ["team"] = "x" });
        created.Columns.Select(c => (c.ColumnName, c.Description)).ShouldBe([("a", "first"), ("b", null)]);
        created.Columns[0].Meta.ShouldBe(new Dictionary<string, string> { ["team"] = "x" });

        var next = CatalogGovernanceRatchet.Merge(DbtWrite(Stored(), "dbt 2", "next text", record), created);
        (next.Table.DisplayName, next.Table.Description, next.Columns[0].Description).ShouldBe(("dbt 2", "next text", "dbt"));
        CatalogGovernanceRatchet.Merge(Stored(), null).ShouldNotBeNull();
    }

    [Theory]
    [InlineData("{\"Description\":\"a\",\"1\":\"b\"}", 1)]
    [InlineData("{\"Description\":\"a\",\" Description \":\"b\"}", 1)]
    [InlineData("{\"DisplayName, Description\":\"a\"}", 0)]
    [InlineData("{\"1\":\"a\"}", 0)]
    [InlineData("{\"description\":\"a\"}", 0)]
    [InlineData("{\"Description\":null}", 0)]
    [InlineData("{\"Description\":\"a\",\"Description\":\"b\"}", 1)]
    [InlineData("{\"Description\":\"\\ud800\"}", 0)]
    [InlineData("{\"\\ud800\":\"a\"}", 0)]
    [InlineData("[\"Description\"]", 0)]
    [InlineData("not json", 0)]
    public void A_record_is_read_by_exact_field_names_and_any_other_value_is_an_empty_one(string value, int fields)
    {
        var meta = new Dictionary<string, string> { [ReviewedCatalogTexts.MarkerKey] = value };

        ReviewedCatalogTexts.Origins(meta).Count.ShouldBe(fields);
        ReviewedCatalogTexts.Origins(new Dictionary<string, string> { [ReviewedCatalogTexts.MarkerKey] = value + '\ud800' }).Count.ShouldBeLessThanOrEqualTo(fields);
    }

    [Fact]
    public void An_approval_sets_every_kind_of_text_and_records_where_it_came_from()
    {
        var after = Approve(
            Stored(),
            new ReviewedTextEdit(null, ReviewedText.DisplayName, "Old", "New", "p1"),
            new ReviewedTextEdit(null, ReviewedText.Description, "Old text", "New text", "p2"),
            new ReviewedTextEdit(null, ReviewedText.SearchTerms, null, "[\"crane\"]", "p3"),
            new ReviewedTextEdit(null, ReviewedText.Granularity, null, "One row per day", "p4"),
            new ReviewedTextEdit("a", ReviewedText.SearchTerms, "[\"dbt term\"]", "[\"kran\"]", "p5"),
            new ReviewedTextEdit("a", ReviewedText.DisplayName, null, "Title", "p6"));

        (after.Table.DisplayName, after.Table.Description, ReviewedCatalogTexts.GranularityOf(after.Table)).ShouldBe(("New", "New text", "One row per day"));
        CatalogSearchTerms.OfTable(after.Table).ShouldBe(["crane"]);
        after.Table.SourceMeta!["team"].ShouldBe("x");
        ReviewedCatalogTexts.Origins(after.Table.SourceMeta)[ReviewedText.Granularity].ShouldBe("p4");
        var column = after.Columns[0];
        (column.DisplayName, CatalogSearchTerms.OfColumn(column).Single()).ShouldBe(("Title", "kran"));
        ReviewedCatalogTexts.Origins(column.Meta).ShouldBe(new Dictionary<ReviewedText, string> { [ReviewedText.DisplayName] = "p6", [ReviewedText.SearchTerms] = "p5" }, ignoreOrder: true);
        ReviewedCatalogTexts.Apply(Stored(), [new ReviewedTextEdit("a", ReviewedText.DisplayName, null, "Title", "p")]).Columns.Count.ShouldBe(1, "only changed columns are written");
    }

    [Theory]
    [InlineData("dbt title", "dbt text")]
    [InlineData("", null)]
    public void A_dbt_sync_keeps_approved_texts_and_still_owns_the_others(string title, string? description)
    {
        var stored = Approve(
            Stored(),
            new ReviewedTextEdit(null, ReviewedText.DisplayName, "Old", "Approved", "p1"),
            new ReviewedTextEdit(null, ReviewedText.SearchTerms, null, "[\"crane\"]", "p2"),
            new ReviewedTextEdit(null, ReviewedText.Granularity, null, "One row per day", "p3"),
            new ReviewedTextEdit("a", ReviewedText.SearchTerms, "[\"dbt term\"]", "[\"kran\"]", "p4"));

        var merged = CatalogGovernanceRatchet.Merge(DbtWrite(stored, title, description, new Dictionary<string, string> { ["team"] = "y" }), stored);

        merged.Table.DisplayName.ShouldBe("Approved");
        merged.Table.Description.ShouldBe(description, "no person approved the description");
        merged.Table.SourceMeta!["team"].ShouldBe("y");
        CatalogSearchTerms.OfTable(merged.Table).ShouldBe(["crane"]);
        ReviewedCatalogTexts.GranularityOf(merged.Table).ShouldBe("One row per day");
        CatalogSearchTerms.OfColumn(merged.Columns[0]).ShouldBe(["kran"]);
        merged.Columns[0].DisplayName.ShouldBe("dbt a");
        merged.Columns[1].DisplayName.ShouldBe("dbt b");
        ReviewedCatalogTexts.Origins(merged.Table.SourceMeta)[ReviewedText.DisplayName].ShouldBe("p1");
    }

    [Fact]
    public void A_dbt_sync_without_any_approval_writes_as_before_and_cannot_claim_one()
    {
        var claim = new Dictionary<string, string> { [ReviewedCatalogTexts.MarkerKey] = "{\"DisplayName\":\"x\"}" };
        var incoming = DbtWrite(Stored(), "dbt title", null, claim) with { Columns = [new TableColumn { ColumnName = "a", DataType = "int", Meta = claim }] };

        var merged = CatalogGovernanceRatchet.Merge(incoming, Stored());

        merged.Table.DisplayName.ShouldBe("dbt title");
        ReviewedCatalogTexts.Origins(merged.Table.SourceMeta).ShouldBeEmpty();
        ReviewedCatalogTexts.Origins(merged.Columns[0].Meta).ShouldBeEmpty();
    }

    public static TheoryData<string> Sources => ["dbt", "git", "import"];

    private static CatalogWriteIntent IntentOf(string source) => source switch
    {
        "dbt" => Dbt,
        "git" => Autheris.Application.Catalog.Sync.HttpApiSyncService.GitSyncIntent,
        _ => CatalogWriteIntent.Preserve
    };

    [Theory]
    [MemberData(nameof(Sources))]
    public void Every_source_is_treated_alike_and_its_different_text_becomes_visible(string source)
    {
        var stored = Approve(
            Stored(),
            new ReviewedTextEdit(null, ReviewedText.Description, "Old text", "Approved", "p1"),
            new ReviewedTextEdit("a", ReviewedText.Description, null, "Approved column", "p2"));

        var write = DbtWrite(stored, "title", "source text") with { WriteIntent = IntentOf(source), ReplaceColumns = source == "git" };
        var merged = CatalogGovernanceRatchet.Merge(write, stored);

        (merged.Table.Description, merged.Columns[0].Description, merged.Columns[1].Description).ShouldBe(("Approved", "Approved column", "dbt"));
        ReviewedCatalogTexts.Approval(merged, null, ReviewedText.Description).ShouldBe(("p1", "source text"));
        ReviewedCatalogTexts.Approval(merged, "A", ReviewedText.Description).ShouldBe(("p2", "dbt"));

        // A write that only carries the state forward keeps the record, and the next write of the source with the approved text settles it.
        var carried = CatalogGovernanceRatchet.Merge(merged with { WriteIntent = CatalogWriteIntent.Preserve }, merged);
        ReviewedCatalogTexts.Approval(carried, null, ReviewedText.Description).ShouldBe(("p1", "source text"));
        var settled = CatalogGovernanceRatchet.Merge(DbtWrite(stored, "title", "Approved") with { WriteIntent = IntentOf(source) }, carried);
        ReviewedCatalogTexts.Approval(settled, null, ReviewedText.Description).ShouldBe(("p1", null));
    }

    [Fact]
    public void An_approval_settles_the_text_a_source_brought()
    {
        var stored = Approve(Stored(), new ReviewedTextEdit(null, ReviewedText.Description, "Old text", "Approved", "p1"));
        var merged = CatalogGovernanceRatchet.Merge(DbtWrite(stored, "title", "source text"), stored);

        var next = Approve(merged, new ReviewedTextEdit(null, ReviewedText.Description, "Approved", "Source text, revised", "p2"));

        ReviewedCatalogTexts.Approval(next, null, ReviewedText.Description).ShouldBe(("p2", null));
    }

    [Fact]
    public void A_later_approval_replaces_an_approved_text()
    {
        var first = Approve(Stored(), new ReviewedTextEdit(null, ReviewedText.DisplayName, "Old", "First", "p1"));
        var edit = new ReviewedTextEdit(null, ReviewedText.DisplayName, "First", "Second", "p2");

        ReviewedCatalogTexts.Compare(first, edit).ShouldBe(ReviewedTextState.AsExpected);
        var second = Approve(first, edit);

        second.Table.DisplayName.ShouldBe("Second");
        ReviewedCatalogTexts.Origins(second.Table.SourceMeta)[ReviewedText.DisplayName].ShouldBe("p2");
    }

    [Fact]
    public void A_definition_a_person_writes_replaces_an_approved_column_description()
    {
        var stored = Approve(Stored(), new ReviewedTextEdit("a", ReviewedText.Description, null, "Approved", "p1"), new ReviewedTextEdit("b", ReviewedText.Description, null, "Approved", "p2"));
        var definition = stored with
        {
            Columns = [new TableColumn { ColumnName = "a", DataType = "int", Description = "By hand" }, new TableColumn { ColumnName = "b", DataType = "int", Description = "Approved" }],
            ReplaceColumns = true,
            WriteIntent = new CatalogWriteIntent { IncomingOwnsRouting = true, IsDirectEdit = true }
        };

        var merged = CatalogGovernanceRatchet.Merge(definition, stored);

        merged.Columns.Select(c => c.Description).ShouldBe(["By hand", "Approved"]);
        ReviewedCatalogTexts.Origins(merged.Columns[0].Meta).ShouldBeEmpty();
        ReviewedCatalogTexts.Origins(merged.Columns[1].Meta).ShouldContainKey(ReviewedText.Description);
    }
}
