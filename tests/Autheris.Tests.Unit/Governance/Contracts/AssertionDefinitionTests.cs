namespace Autheris.Tests.Unit.Governance.Contracts;

using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>A proposal carries the definition of a rule as text, so the text must give exactly the definition back.</summary>
[Trait("Category", "Security")]
public sealed class AssertionDefinitionTests
{
    [Theory]
    [InlineData("""{"description":"a 'b' \u00e4 <c>","expression":"SELECT \"x\" | y","threshold":"mustBe=0"}""")]
    [InlineData("not json")]
    [InlineData("")]
    [InlineData("[1]")]
    [InlineData(null)]
    public void A_definition_round_trips_without_its_result(string? rule)
    {
        var assertion = new StoredAssertion("a", AssertionType.Completeness, "email", rule, AssertionSeverity.Critical, AssertionState.Pass, "R", DateTimeOffset.UnixEpoch);

        var parsed = AssertionDefinition.Parse("a", AssertionDefinition.Serialize(assertion))!;

        parsed.ShouldBe(assertion with { State = AssertionState.Unknown, ReasonCode = null, EvaluatedAt = null });
        AssertionDefinition.Summarize(parsed).ShouldBe(AssertionDefinition.Summarize(assertion));
    }

    [Fact]
    public void The_summary_names_the_severity_and_changes_with_every_part_and_shows_no_text()
    {
        var assertion = new StoredAssertion("a", AssertionType.RowCount, "email", "{\"expression\":\"secret\"}", AssertionSeverity.Warning);
        var summary = AssertionDefinition.Summarize(assertion);

        summary.ShouldStartWith("WARNING sha256:");
        summary.ShouldNotContain("secret");
        foreach (var changed in new[] { assertion with { Type = AssertionType.Freshness }, assertion with { Column = null }, assertion with { RuleJson = "{}" }, assertion with { Severity = AssertionSeverity.Info } })
        {
            AssertionDefinition.Summarize(changed).ShouldNotBe(summary);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("CRITICAL")]
    [InlineData("{}")]
    [InlineData("""{"severity":"HIGH","type":"RowCount"}""")]
    [InlineData("""{"severity":"CRITICAL","type":"99"}""")]
    [InlineData("""{"severity":7,"type":"RowCount"}""")]
    public void Any_other_text_is_no_definition(string? text)
    {
        AssertionDefinition.Parse("a", text).ShouldBeNull();
    }
}
