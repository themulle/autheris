using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Interfaces;
using Autheris.Tests.Common.Enforcement;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>The enforcement harness itself, without a host: an answer with one broken rule must be reported, a correct one must not, and nothing is left out silently.</summary>
[Trait("Category", "Security")]
public sealed class EnforcementHarnessTests
{
    private static readonly IReadOnlyList<FactRow> Rows = Facts.Rows(seed: 1);

    private static readonly EnforcementCase Read = EnforcementCases.Fixed.Single(c => c.Name == "scope-text");

    private static readonly EnforcementCase Groups = EnforcementCases.Fixed.Single(c => c.Name == "groups");

    private static Observation Expected(EnforcementCase c, bool protectGroups = false) => new EnforcementOracle(foldText: false).Expected(c, Rows, protectGroups);

    private static IReadOnlyList<Aspect> Compare(EnforcementCase c, Observation answer, bool protectGroups = false) =>
        [.. EnforcementComparer.Compare(Expected(c, protectGroups), answer, c).Select(d => d.Aspect).Distinct()];

    /// <summary>The answer of a channel that enforces everything, with <paramref name="change"/> applied to every row.</summary>
    private static Observation Answer(Func<FactRow, bool> visible, Action<Dictionary<string, string?>, FactRow>? change = null) => new([.. Rows.Where(visible).Select(row =>
    {
        var cells = EnforcementOracle.VisibleColumns(Read.Policy).ToDictionary(c => c, c => new EnforcementOracle(foldText: false).Cell(Read.Policy, row, c)?.Replace(EnforcementOracle.TokenMark, "token of "));
        change?.Invoke(cells, row);
        return (IReadOnlyDictionary<string, string?>)cells;
    })]);

    private static bool InScope(FactRow row) => row["cat"] == "b";

    [Fact]
    public void Correct_answer_has_no_difference() => Compare(Read, Answer(InScope)).ShouldBeEmpty();

    [Fact]
    public void Missing_row_filter_is_reported() => Compare(Read, Answer(_ => true)).ShouldBe([Aspect.ExtraRows]);

    [Fact]
    public void Lost_rows_are_reported() => Compare(Read, Answer(_ => false)).ShouldBe([Aspect.MissingRows]);

    [Theory]
    [InlineData("secret")]
    [InlineData("iban")]
    [InlineData("born")]
    [InlineData("salary")]
    [InlineData("alias")]
    public void Clear_value_of_a_masked_column_is_reported(string column) => Compare(Read, Answer(InScope, (cells, row) => cells[column] = row[column])).ShouldBe([Aspect.Cell]);

    [Fact]
    public void Column_that_should_be_hidden_is_reported()
    {
        var hidden = Read with { Policy = FactPolicy.Of(new FactGrant([new Atom("cat", Op.Eq, "b")], new Dictionary<string, CellLevel> { ["note"] = CellLevel.Hidden })) };

        Compare(hidden, Answer(InScope)).ShouldBe([Aspect.Columns]);
    }

    [Fact]
    public void Group_below_the_minimum_size_is_reported()
    {
        Compare(Groups, Expected(Groups), protectGroups: true).ShouldBe([Aspect.ExtraRows]);
        Compare(Groups, Expected(Groups, protectGroups: true), protectGroups: true).ShouldBeEmpty();
    }

    [Fact]
    public void Refusal_and_answer_are_different()
    {
        var masked = EnforcementCases.Fixed.Single(c => c.Name == "filter-masked");

        Compare(masked, new Observation([])).ShouldBe([Aspect.Answered]);
        Compare(masked, Observation.Refused(RefusalKind.ServerError, null)).ShouldBe([Aspect.RefusalKind]);
        Compare(Read, Observation.Refused(RefusalKind.AccessDenied, null)).ShouldBe([Aspect.Refused]);
    }

    /// <summary>An answer instead of a refusal is not only another answer: rows outside of the scope and rows that match by a clear value are found in it.</summary>
    [Theory]
    [InlineData("filter-masked", "salary", 5000)]
    [InlineData("filter-hidden", "lvl", 5)]
    public void Filter_on_the_clear_value_of_a_column_that_is_not_clear_is_reported(string name, string column, int from)
    {
        var filtered = EnforcementCases.Fixed.Single(c => c.Name == name);

        Leaks(filtered, new Observation([.. Rows.Where(r => r[column] is { } value && int.Parse(value, System.Globalization.CultureInfo.InvariantCulture) >= from).Select(r => Keyed(r["id"]))]))
            .ShouldBe([Aspect.ClearValue]);
        Leaks(filtered, new Observation([])).ShouldBeEmpty();
        var shown = new EnforcementOracle(foldText: false).KeysOverShownValues(filtered, Rows)!;
        Leaks(filtered, new Observation([.. shown.Select(Keyed)])).ShouldBeEmpty();
    }

    [Fact]
    public void Row_outside_of_the_scope_is_reported_whatever_was_expected()
    {
        var all = new Observation([.. Rows.Select(r => Keyed(r["id"]))]);
        var refused = Read with { Request = new FactRequest(["id"], [new Atom("salary", Op.Ge, "0")]) };

        Leaks(Read, all).ShouldBe([Aspect.OutOfScope]);
        Leaks(refused, all).ShouldContain(Aspect.OutOfScope);
        Leaks(Groups with { Policy = Read.Policy }, new Observation([new Dictionary<string, string?> { ["cat"] = "b", ["n"] = "33" }])).ShouldBe([Aspect.OutOfScope]);
        Leaks(EnforcementCases.Fixed.Single(c => c.Name == "scope-number-range-in-text"), all).ShouldBe([Aspect.OutOfScope]);
    }

    /// <summary>No entry of the list accepts a leak, whatever the channel, the source and the case, and none a filter on a column that is not clear.</summary>
    [Fact]
    public void No_listed_difference_accepts_a_leak()
    {
        FactSource[] sources =
        [
            new("pg", SourceKind.Sql, "pg", Rows), new("ms", SourceKind.Sql, "ms", Rows, FoldsText: true), new("web", SourceKind.Http, "web", Rows),
            new("plug", SourceKind.Plugin, "plug", Rows), new("prod", SourceKind.Product, "prod", Rows),
        ];
        var masked = EnforcementCases.Fixed.Single(c => c.Name == "filter-masked");
        var notEqual = EnforcementCases.Fixed.Single(c => c.Name == "scope-not-equal-spelling");
        foreach (var source in sources)
        {
            foreach (var channel in EnforcementChannels.Channels.Select(c => c.Name))
            {
                foreach (var c in EnforcementCases.Fixed)
                {
                    foreach (var aspect in new[] { Aspect.ClearValue, Aspect.OutOfScope })
                    {
                        KnownDifferences.Find(new Difference(c, source, channel, aspect, "salary", "'***'")).ShouldBeNull();
                    }
                }

                // OLAP filters by the shown values: that it answers is listed, what it returns is compared with them.
                KnownDifferences.Find(new Difference(masked, source, channel, Aspect.Answered, "MaskedColumn", string.Empty)).ShouldBe(channel == "olap" ? KnownDifferences.All.Single(k => k.Id == "masked-column-in-duckdb") : null);
                KnownDifferences.Find(new Difference(notEqual, source, channel, Aspect.ExtraRows, "3", string.Empty)).ShouldBeNull();
            }
        }
    }

    /// <summary>The page of a case of the nightly run: the row scope in memory leaves out rows 30 and 29, so the page ends at 18 and 17.</summary>
    [Theory]
    [InlineData("web", SourceKind.Http, "18,17", true)]
    [InlineData("plug", SourceKind.Plugin, "17,18", true)]
    [InlineData("pg", SourceKind.Sql, "18,17", false)]
    [InlineData("web", SourceKind.Http, "18", false)]
    [InlineData("web", SourceKind.Http, "18,17,16", false)]
    [InlineData("web", SourceKind.Http, "18,33", false)]
    public void Shifted_page_of_a_not_equal_scope_is_accepted_with_exactly_its_rows(string key, SourceKind kind, string extra, bool accepted)
    {
        var levels = new Dictionary<string, CellLevel>();
        var page = new EnforcementCase("page", FactPolicy.Of(new FactGrant([new Atom("region", Op.Ne, "EU")], levels), new FactGrant([new Atom("cat", Op.In, "a", "b")], levels)),
            new FactRequest(["id"], OrderBy: "id", Descending: true, Limit: 6, Offset: 5));
        Difference Of(EnforcementCase c) => new(c, new FactSource(key, kind, key, Rows), "rest", Aspect.ExtraRows, "2", extra);

        Expected(page).Rows!.Select(r => r["id"]).ShouldBe(["24", "23", "22", "21", "20", "19"]);
        KnownDifferences.Find(Of(page))?.Id.ShouldBe("not-equal-page-in-memory");
        (KnownDifferences.Find(Of(page)) is not null).ShouldBe(accepted);
        KnownDifferences.Find(Of(page with { Policy = FactPolicy.Of(new FactGrant([], levels)) })).ShouldBeNull();
        KnownDifferences.Find(Of(page with { Request = new FactRequest(["id"]) })).ShouldBeNull();
    }

    private static Dictionary<string, string?> Keyed(string? id) => new() { ["id"] = id };

    private static IReadOnlyList<Aspect> Leaks(EnforcementCase c, Observation answer) => [.. EnforcementComparer.Leaks(Expected(c), answer, c, Rows).Select(d => d.Aspect).Distinct()];

    /// <summary>A new ingress channel needs an adapter or a stated reason.</summary>
    [Fact]
    public void Every_ingress_channel_is_covered()
    {
        var covered = EnforcementChannels.Channels.Select(c => c.Ingress).OfType<IngressChannel>().Concat(EnforcementChannels.NotCovered.Keys).Distinct();

        covered.Order().ShouldBe(IngressChannels.All.Select(c => c.Channel).Order());
    }

    [Fact]
    public void Cases_are_named_uniquely_and_repeat_for_a_seed()
    {
        EnforcementCases.Fixed.Select(c => c.Name).ShouldBeUnique();
        EnforcementCases.Random(7, 20).Select(c => c.ToString()).ShouldBe(EnforcementCases.Random(7, 20).Select(c => c.ToString()));
        EnforcementCases.Random(8, 20).Select(c => c.ToString()).ShouldNotBe(EnforcementCases.Random(7, 20).Select(c => c.ToString()));
        KnownDifferences.All.Select(k => k.Id).ShouldBeUnique();
    }

    /// <summary>The generated rows contain what the comparison is about: NULL in every column but the key, several spellings of a word, a small group.</summary>
    [Fact]
    public void Rows_contain_the_hard_values()
    {
        foreach (var column in Facts.Columns.Where(c => c.Name is not ("id" or "cat")))
        {
            Rows.ShouldContain(r => r[column.Name] == null, column.Name);
            Rows.ShouldContain(r => r[column.Name] != null, column.Name);
        }

        Rows.Select(r => r["region"]).Distinct().ShouldBe(["EU", "US", "CH", "eu", "EU ", null], ignoreOrder: true);
        Rows.GroupBy(r => r["cat"]).Select(g => g.Count()).Min().ShouldBeLessThan(Facts.DefaultMinGroupSize);
    }
}
