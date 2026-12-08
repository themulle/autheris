using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Classification;

[Trait("Category", "Security")]
public sealed class ClassificationSourceRankTests
{
    [Fact]
    public void Rank_ManualSourcesShareTopRank()
    {
        ClassificationSource.Rank(ClassificationSource.Admin).ShouldBe(ClassificationSource.ManualRank);
        ClassificationSource.Rank(ClassificationSource.Owner).ShouldBe(ClassificationSource.ManualRank);
        ClassificationSource.Rank(ClassificationSource.Proposal).ShouldBe(2);
        ClassificationSource.Rank(ClassificationSource.Ingestion).ShouldBe(1);
        ClassificationSource.Rank(ClassificationSource.Admin).ShouldBeGreaterThan(ClassificationSource.Rank(ClassificationSource.Proposal));
        ClassificationSource.Rank(ClassificationSource.Proposal).ShouldBeGreaterThan(ClassificationSource.Rank(ClassificationSource.Ingestion));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("product")]
    [InlineData("ingestion")]
    [InlineData("manual")]
    [InlineData("SOMETHING_ELSE")]
    public void Rank_UnknownOrNull_IsManual(string? source)
    {
        // Fail closed: an unrecognised stored source can never be overwritten by a lower-ranked writer (the SQL rank expression agrees).
        ClassificationSource.Rank(source).ShouldBe(ClassificationSource.ManualRank);
        ClassificationSource.IsKnown(source).ShouldBeFalse();
    }
}
