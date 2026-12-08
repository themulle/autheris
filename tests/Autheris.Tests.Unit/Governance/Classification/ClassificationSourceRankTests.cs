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

    [Theory]
    [InlineData(null, "INGESTION")]
    [InlineData("", "INGESTION")]
    [InlineData("  ", "INGESTION")]
    [InlineData("INGEST", "INGESTION")]
    [InlineData("SEED", "INGESTION")]
    [InlineData("INGESTION", "INGESTION")]
    [InlineData("proposal", "PROPOSAL")]
    [InlineData("OWNER", "OWNER")]
    [InlineData("ADMIN", "ADMIN")]
    [InlineData("MANUAL", "ADMIN")]
    [InlineData("legacy-import", "ADMIN")]
    public void ForIngestionWrite_AlwaysYieldsAPersistedValue_AndUnknownLabelsFailClosedToManual(string? source, string expected)
    {
        var result = ClassificationSource.ForIngestionWrite(source);

        result.ShouldBe(expected);
        ClassificationSource.IsKnown(result).ShouldBeTrue();
    }
}
