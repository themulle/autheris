namespace Autheris.Tests.Unit.Catalog;

using System.Collections.Generic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class SemanticMetricTextSanitizingTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void MetricSummary_RemovesInvisibleAndBidirectionalCharactersFromLabelAndDescription()
    {
        var metric = new DbtMetric(
            "revenue", "simple", Description: "Net\u200B revenue", Label: "Total\u202E revenue", Filter: null, TypeParams: null,
            [], [], new Dictionary<string, string>());

        var summary = MetricDefinitionSummary.From(metric);

        summary.Label.ShouldBe("Total revenue");
        summary.Description.ShouldBe("Net revenue");
    }
}
