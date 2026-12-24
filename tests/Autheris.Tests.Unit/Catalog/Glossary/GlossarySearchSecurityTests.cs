namespace Autheris.Tests.Unit.Catalog.Glossary;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Catalog.Glossary.GlossaryHarness;

/// <summary>
/// The glossary adds information only about what a caller may see: every answer is the same as in a catalog in which the binding, or the copy, that the
/// caller cannot see does not exist.
/// </summary>
[Trait("Category", "Security")]
public sealed class GlossarySearchSecurityTests
{
    private static readonly GlossaryConcept[] Concepts =
    [
        Term("salary", "Monthly salary", alt: ["Payroll amount"]),
        Term("region", "Sales region"),
        Term("payment", "Payment region code"),
    ];

    private static readonly string[] Queries = ["salary", "payroll region", "region code", "sales payment region", "monthly", "roll"];

    // "staff" holds the column in question; the other tables compete for the same words.
    private static TableMetadata[] Catalog(bool bound) =>
    [
        Table("staff", [Column("id"), Column("amount", bound ? ["salary", "payment"] : []), Column("area", "region")]),
        Table("payroll_runs", [Column("id"), Column("code", "payment")]),
        Table("region_list", [Column("id"), Column("sales_code")], ["region"]),
        Table("amount_code", [Column("id", "region")]),
        Table("sales_payment", [Column("id")], ["payment"]),
    ];

    public static TheoryData<string> Restrictions() => ["denied", "withheld", "hidden"];

    [Theory]
    [MemberData(nameof(Restrictions))]
    public async Task A_term_on_a_column_the_caller_cannot_read_changes_no_answer(string restriction)
    {
        var limits = restriction switch
        {
            "denied" => new Limits { Denied = ["staff.amount"] },
            "withheld" => new Limits { TextWithheld = ["staff.amount"] },
            _ => new Limits(),
        };
        TableMetadata[] Tables(bool bound) => [.. Catalog(bound).Select(t => t with
        {
            Columns = [.. t.Columns.Select(c => restriction == "hidden" && t.Identifier.TableName == "staff" && c.ColumnName == "amount" ? Hidden(c) : c)],
        })];

        var with = await (await CreateAsync(Tables(bound: true), Concepts, limits)).AnswersAsync(Queries, ["staff", "region_list"]);
        var without = await (await CreateAsync(Tables(bound: false), Concepts, limits)).AnswersAsync(Queries, ["staff", "region_list"]);

        ShouldBeTheSame(with, without);
        string.Concat(with).ShouldNotContain("Monthly salary");
        string.Concat(await (await CreateAsync(Catalog(bound: true), Concepts)).AnswersAsync(Queries, ["staff"])).ShouldContain("Monthly salary", customMessage: "a caller who may read the column sees the term");
    }

    [Fact]
    public async Task A_copy_the_caller_cannot_discover_changes_no_answer()
    {
        TableMetadata[] Tables(bool withHidden) =>
        [
            .. withHidden ? new[] { Table("orders_main", [Column("id")], ["region"], logical: "erp.orders", role: "main") } : [],
            .. withHidden ? new[] { Table("orders_300", [Column("id")], ["region"], logical: "erp.orders", role: "variant") } : [],
            Table("orders_100", [Column("id")], ["region"], logical: "erp.orders", role: "variant"),
            Table("orders_200", [Column("id")], ["region"], logical: "erp.orders", role: "copy"),
            Table("stock_1", [Column("id")], ["region"], logical: "erp.stock", role: "variant", main: "orders_main"),
            Table("sales_region", [Column("id")]),
        ];
        var limits = new Limits { InvisibleTables = ["orders_main", "orders_300"] };
        string[] described = ["orders_100", "orders_200", "stock_1"];

        var harness = await CreateAsync(Tables(withHidden: true), Concepts, limits);
        var with = await harness.AnswersAsync(Queries, described);
        var without = await (await CreateAsync(Tables(withHidden: false), Concepts, limits)).AnswersAsync(Queries, described);

        ShouldBeTheSame(with, without);
        string.Concat(with).ShouldNotContain("orders_main");
        var hits = await harness.SearchAsync("region");
        hits.Count.ShouldBe(3, "the visible copies are one hit");
        hits.ShouldAllBe(h => h.TableRole == null, "a role that only says that there is a main copy is left out");
        hits.Single(h => h.TableIdentifier.TableName == "stock_1").LogicalTable.ShouldBeNull();
        hits.SelectMany(h => h.Variants ?? []).ShouldAllBe(v => v.Role == null);
    }

    [Fact]
    public async Task A_deprecated_term_neither_finds_nor_explains_a_table()
    {
        var harness = await CreateAsync([Table("t1", [Column("id", "old")], ["old"])], [Term("old", "Former label", GlossaryTermStatus.Deprecated)]);

        (await harness.SearchAsync("former")).ShouldBeEmpty();
        (await harness.DescribeAsync("t1")).Glossary?.Terms.ShouldBeEmpty();
    }

    [Fact]
    public void Labels_and_definitions_are_cleaned_and_bounded()
    {
        GlossaryRules.CleanLabel("a​b\u0007\n" + new string('x', 500))!.Length.ShouldBe(GlossaryRules.MaxLabelRunes);
        GlossaryRules.CleanLabel("a‮b")!.ShouldBe("ab");
        GlossaryRules.CleanLabel("​").ShouldBeNull();
        GlossaryRules.CleanDefinition(new string('x', 9000))!.Length.ShouldBe(GlossaryRules.MaxDefinitionRunes);
        GlossaryRules.ParseTerms("[\"ok\",\"not ok\",\"\"]").ShouldBe(["ok"]);
        GlossaryRules.ParseTerms("{").ShouldBeEmpty();
    }

    [Fact]
    public void A_binding_never_changes_classification_masking_keys_or_filters()
    {
        var table = Catalog(bound: true)[0] with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["amount"] = new() { RuleType = "NULLIFY" } },
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(),
        };

        var attached = new CatalogGlossary(2, Concepts).Attach([table])[0];

        attached.Glossary.ShouldNotBeNull();
        (attached with { Glossary = null }).ShouldBe(table, "attaching adds the glossary and nothing else");
        ClassificationMetadata.IsTableSensitive(attached).ShouldBe(ClassificationMetadata.IsTableSensitive(table));
        System.Text.Json.JsonSerializer.Serialize(attached).ShouldBe(System.Text.Json.JsonSerializer.Serialize(table), "the glossary is never serialized with the table");
    }

    private static void ShouldBeTheSame(List<string> with, List<string> without)
    {
        with.Count.ShouldBe(without.Count);
        for (var i = 0; i < with.Count; i++)
        {
            with[i].ShouldBe(without[i], $"answer {i}");
        }
    }

    private static TableColumn Hidden(TableColumn c) => new() { Id = c.Id, ColumnName = c.ColumnName, DataType = c.DataType, Meta = c.Meta, DiscoveryHidden = true };
}
