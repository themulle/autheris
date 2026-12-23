using Autheris.Application.Analytics.Semantic;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Analytics;

/// <summary>A time dimension reference with a grain in a dbt filter template compares the column truncated to that grain.</summary>
public sealed class SemanticDbtFilterGrainTests
{
    private static readonly DbtSemanticModel Orders = new(
        "orders", string.Empty, "orders",
        [new DbtEntity("order", "primary")],
        [],
        [new DbtDimension("ordered_at", "time", null), new DbtDimension("status", "categorical", null)]);

    private static CleanedDbtFilterResult Clean(string filter, bool crossModel = false) =>
        SemanticDbtFilterTemplate.CleanAndResolve(filter, Orders, [Orders], crossModel);

    [Theory]
    [InlineData("day")]
    [InlineData("month")]
    [InlineData("quarter")]
    [InlineData("year")]
    public void TimeDimensionWithGrain_IsTruncatedToTheGrain(string grain)
    {
        var cleaned = Clean($"{{{{ TimeDimension('order__ordered_at', '{grain}') }}}} <= '2026-03-31'");

        cleaned.CleanedSql.ShouldBe($"date_trunc('{grain}', ordered_at) <= '2026-03-31'");
        cleaned.HasUnreachableReference.ShouldBeFalse();
    }

    [Fact]
    public void TimeDimensionWithoutGrain_AndPlainDimension_AreNotWrapped()
    {
        Clean("{{ TimeDimension('order__ordered_at') }} >= '2026-01-01'").CleanedSql.ShouldBe("ordered_at >= '2026-01-01'");
        Clean("{{ Dimension('order__status') }} = 'x'").CleanedSql.ShouldBe("status = 'x'");
    }

    [Fact]
    public void UnknownGrain_IsNotResolved() =>
        Clean("{{ TimeDimension('order__ordered_at', 'fortnight') }} = '2026-03-01'").HasUnreachableReference.ShouldBeTrue();
}
