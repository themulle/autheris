using System;
using System.Linq;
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

    // The method name is kept for the security baseline; an ingestion-path writer now yields INGESTION (never ADMIN) for every non-product label.
    [Theory]
    [InlineData(null, "INGESTION")]
    [InlineData("", "INGESTION")]
    [InlineData("  ", "INGESTION")]
    [InlineData("INGEST", "INGESTION")]
    [InlineData("SEED", "INGESTION")]
    [InlineData("INGESTION", "INGESTION")]
    [InlineData("proposal", "PROPOSAL")]
    [InlineData("PRODUCT", "OWNER")]
    [InlineData("product", "OWNER")]
    [InlineData("OPENAPI", "INGESTION")]
    [InlineData("DATACATALOG", "INGESTION")]
    [InlineData("OWNER", "INGESTION")]
    [InlineData("ADMIN", "INGESTION")]
    [InlineData("MANUAL", "INGESTION")]
    [InlineData("legacy-import", "INGESTION")]
    public void ForIngestionWrite_AlwaysYieldsAPersistedValue_AndUnknownLabelsFailClosedToManual(string? source, string expected)
    {
        var result = ClassificationSource.ForIngestionWrite(source);

        result.ShouldBe(expected);
        result.ShouldNotBe(ClassificationSource.Admin);
        ClassificationSource.IsKnown(result).ShouldBeTrue();
    }

    [Fact]
    public void AutomatedSyncLabels_PersistAsIngestion_AndProductProjectionsAsOwner()
    {
        var column = new TableColumn { Id = Guid.NewGuid(), ColumnName = "ssn", DataType = "varchar" };

        string Persisted(string label) => ClassificationSource.ForIngestionWrite(
            ClassificationMetadata.AssignPii([column], label)["ssn"].Single().Source);

        Persisted(ClassificationSource.Ingestion).ShouldBe(ClassificationSource.Ingestion);
        Persisted("OPENAPI").ShouldBe(ClassificationSource.Ingestion);
        Persisted("DATACATALOG").ShouldBe(ClassificationSource.Ingestion);
        Persisted(ClassificationSource.Product).ShouldBe(ClassificationSource.Owner);
        ClassificationSource.Rank(Persisted("OPENAPI")).ShouldBe(ClassificationSource.IngestionRank);
    }
}
