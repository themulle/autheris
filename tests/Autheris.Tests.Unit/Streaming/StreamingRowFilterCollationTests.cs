namespace Autheris.Tests.Unit.Streaming;

using System.Collections.Generic;
using Autheris.Application.Streaming.Services;
using Autheris.Domain.Common;
using Shouldly;
using Xunit;

public sealed class StreamingRowFilterCollationTests
{
    [Fact]
    public void NotEquals_CaseVariant_RowDropped()
    {
        // NOT (dept = 'HR') when dept = 'hr'
        // Ordinal comparison: 'hr' != 'HR' (true -> NOT false)
        // Collation comparison: 'hr' == 'HR' (false -> NOT true)
        // Disagreement yields UNKNOWN (null) which SQL/Matches treats as fail-closed (false).
        var payload = new Dictionary<string, object?> { ["dept"] = "hr" };
        var matches = StreamingRowFilterAstEvaluator.Matches(payload, "NOT (dept = 'HR')", DatabaseDialect.PostgreSql);

        matches.ShouldBeFalse();
    }

    [Fact]
    public void NotEquals_TrailingSpace_RowDropped()
    {
        // dept <> 'HR' when dept = 'HR '
        // Ordinal comparison: 'HR ' <> 'HR' is true
        // Collation comparison: 'HR '.TrimEnd() <> 'HR'.TrimEnd() is false
        // Disagreement yields UNKNOWN (null) -> dropped
        var payload = new Dictionary<string, object?> { ["dept"] = "HR " };
        var matches = StreamingRowFilterAstEvaluator.Matches(payload, "dept <> 'HR'", DatabaseDialect.SqlServer);

        matches.ShouldBeFalse();
    }

    [Fact]
    public void Like_CaseVariant_RowDropped()
    {
        // region LIKE 'EU%' when region = 'eu-internal'
        // Case-sensitive LIKE is false, case-insensitive LIKE is true
        // Disagreement yields UNKNOWN (null) -> dropped
        var payload = new Dictionary<string, object?> { ["region"] = "eu-internal" };
        var matches = StreamingRowFilterAstEvaluator.Matches(payload, "region LIKE 'EU%'", DatabaseDialect.PostgreSql);

        matches.ShouldBeFalse();
    }

    [Fact]
    public void NotIn_CaseVariant_RowDropped()
    {
        // dept NOT IN ('HR', 'IT') when dept = 'hr'
        // Ordinal: 'hr' not in set -> NOT IN is true
        // Collation: 'hr' is in set -> NOT IN is false
        // Disagreement yields UNKNOWN (null) -> dropped
        var payload = new Dictionary<string, object?> { ["dept"] = "hr" };
        var matches = StreamingRowFilterAstEvaluator.Matches(payload, "dept NOT IN ('HR', 'IT')", DatabaseDialect.PostgreSql);

        matches.ShouldBeFalse();
    }

    [Fact]
    public void ExactMatch_StillAllowed()
    {
        var payload = new Dictionary<string, object?> { ["dept"] = "HR" };
        var matches = StreamingRowFilterAstEvaluator.Matches(payload, "dept = 'HR'", DatabaseDialect.PostgreSql);

        matches.ShouldBeTrue();
    }

    [Fact]
    public void Like_ExactCase_StillMatches()
    {
        var payload = new Dictionary<string, object?> { ["region"] = "EU-central" };
        var matches = StreamingRowFilterAstEvaluator.Matches(payload, "region LIKE 'EU%'", DatabaseDialect.PostgreSql);

        matches.ShouldBeTrue();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("owner IS NULL OR owner = 'me'")]
    [InlineData("owner IS NULL")]
    public void IsNull_ColumnAbsentFromPayload_DoesNotMatch(string filter)
    {
        var keyOnly = new Dictionary<string, object?> { ["id"] = 7 };

        StreamingRowFilterAstEvaluator.Matches(keyOnly, filter, DatabaseDialect.PostgreSql).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("day >= '2024-10-01'", true)]
    [InlineData("day < '2024-10-01'", false)]
    [InlineData("day IN ('2024-10-01', '2024-10-02')", true)]
    [InlineData("day NOT IN ('2024-10-01', 'some day')", false)]
    [InlineData("day <> 'some day'", false)]
    [InlineData("ref = '6F9619FF-8B86-D011-B42D-00CF4FC964FF'", true)]
    [InlineData("ref IN ('6f9619ff-8b86-d011-b42d-00cf4fc964ff')", true)]
    [InlineData("ref <> '6f9619ff-8b86-d011-b42d-00cf4fc964ff'", false)]
    [InlineData("at BETWEEN '2025-02-01T00:00:00' AND '2025-02-01 13:00:00'", true)]
    public void Typed_values_compare_with_the_text_of_the_filter(string filter, bool expected)
    {
        var payload = new Dictionary<string, object?>
        {
            ["day"] = new System.DateTime(2024, 10, 2),
            ["ref"] = System.Guid.Parse("6f9619ff-8b86-d011-b42d-00cf4fc964ff"),
            ["at"] = new System.DateTime(2025, 2, 1, 12, 30, 0),
        };

        StreamingRowFilterAstEvaluator.Matches(payload, filter, DatabaseDialect.PostgreSql).ShouldBe(expected);
    }

    [Fact]
    public void IsNull_ColumnPresentWithNull_Matches()
    {
        var payload = new Dictionary<string, object?> { ["id"] = 7, ["owner"] = null };

        StreamingRowFilterAstEvaluator.Matches(payload, "owner IS NULL", DatabaseDialect.PostgreSql).ShouldBeTrue();
    }
}
