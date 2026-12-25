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
