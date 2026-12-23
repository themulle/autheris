using System.Collections.Generic;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance;

/// <summary>The diff line of a replaced grant shows the rules of both grants and flags removed row filters and columns that become clear.</summary>
[Trait("Category", "Security")]
public sealed class DeclarativeDiffContentTests
{
    [Fact]
    public void A_replacement_that_drops_a_row_filter_and_clears_a_column_is_flagged()
    {
        var policy = new DeclarativeConsentPolicy("sales", "dbo", "orders", "Group", "g", "Allow",
            ColumnRules: [new DeclarativeColumnRule("email", "Clear")]);
        var existing = new Consent
        {
            ColumnRules = [new ConsentColumnRule { ColumnName = "email", AccessLevel = ColumnAccessLevel.Mask }],
            RowFilters = [new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueJson = "[\"EU\"]" }]
        };

        var content = DeclarativeDiffContent.For(policy, [existing]);

        content.ColumnRules.ShouldBe(["email=Clear"]);
        content.PreviousColumnRules.ShouldBe(["email=Mask"]);
        content.RowFilters.ShouldBeEmpty();
        content.Attention.ShouldBe(["ROW_FILTER_REMOVED region EQ [\"EU\"]", "COLUMN_CLEAR email=Clear"]);
    }

    [Fact]
    public void An_unchanged_rule_set_raises_nothing()
    {
        var policy = new DeclarativeConsentPolicy("sales", "dbo", "orders", "Group", "g", "Allow",
            RowFilters: [new DeclarativeRowFilter("region", "EQ", "string", "[\"EU\"]")]);
        var existing = new Consent { RowFilters = [new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueJson = "[\"EU\"]" }] };

        DeclarativeDiffContent.For(policy, [existing]).Attention.ShouldBeEmpty();
    }
}
