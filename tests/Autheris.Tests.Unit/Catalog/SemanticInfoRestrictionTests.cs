namespace Autheris.Tests.Unit.Catalog;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Catalog.Discovery;
using Shouldly;
using Xunit;

/// <summary>The semantic block of an object names only what the caller can see; the author's own texts stay.</summary>
[Trait("Category", "Security")]
public sealed class SemanticInfoRestrictionTests
{
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private static readonly TableIdentifier Salaries = new("hr", "dbo", "salaries");

    private static DiscoverySemanticInfo Info() => new(
        "native", "enforced",
        Metrics:
        [
            new DiscoverySemanticMetric("gross", "simple", "Gross revenue", null, FilterText: "Excludes cancelled orders", Expression: "secret_amount * 0.9"),
            new DiscoverySemanticMetric("net", "derived", "Net revenue", null, Expression: "gross * 0.9")
        ],
        Dimensions:
        [
            new DiscoverySemanticDimension("region", "categorical", "Sales region"),
            new DiscoverySemanticDimension("secret_amount", "categorical", "Hidden column")
        ],
        BaseObjects: [Orders.ToString(), Salaries.ToString()]);

    private static DiscoveryObject Mapped() => new(
        DiscoveryObjectKind.SemanticModel, "sales", "dbo", "revenue", "Revenue", "Model", "NORMAL", [], [], DiscoveryAccessState.Granted, null,
        [new DiscoveryColumn("region", null, "varchar", null, false, false, DiscoveryColumnState.Clear, null)], null, false, false);

    [Fact]
    public async Task NormalCaller_GetsVisibleBasesAndDimensions_AndExpressionsNamingOnlyMetrics_WithAuthorTexts()
    {
        var table = DiscoveryTestBuilder.MakeTable("sales", "revenue", columns: [("region", false, false), ("secret_amount", false, false)]);
        var visibility = OriginVisibility.FromTables([DiscoveryTestBuilder.MakeTable("sales", "orders")]);

        var result = await SemanticInfoRestriction.ApplyAsync(Info(), DiscoveryTestBuilder.User("S-USER", ["AiAgent"]), table, Mapped(), visibility, default);

        result.BaseObjects.ShouldBe([Orders.ToString()]);
        result.Dimensions!.Select(d => d.Name).ShouldBe(["region"]);
        result.Metrics!.Single(m => m.Name == "gross").Expression.ShouldBeNull();
        result.Metrics!.Single(m => m.Name == "gross").FilterText.ShouldBe("Excludes cancelled orders");
        result.Metrics!.Single(m => m.Name == "gross").Description.ShouldBe("Gross revenue");
        result.Metrics!.Single(m => m.Name == "net").Expression.ShouldBe("gross * 0.9");
    }

    [Fact]
    public async Task Administrator_GetsTheCompleteBlock()
    {
        var table = DiscoveryTestBuilder.MakeTable("sales", "revenue", columns: [("region", false, false), ("secret_amount", false, false)]);

        var result = await SemanticInfoRestriction.ApplyAsync(Info(), DiscoveryTestBuilder.User("S-ADMIN", ["GovernanceAdmin"]), table, Mapped(), OriginVisibility.None, default);

        result.BaseObjects.ShouldBe(Info().BaseObjects);
        result.Dimensions!.Count.ShouldBe(2);
        result.Metrics!.Single(m => m.Name == "gross").Expression.ShouldBe("secret_amount * 0.9");
    }
}
