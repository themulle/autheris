using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Policy;

/// <summary>A tuple IN list is evaluated only when every tuple has the arity of the column list; anything else denies every row.</summary>
[Trait("Category", "Security")]
public sealed class InMemoryRowFilterTupleInTests
{
    private static readonly TableMetadata Meta = new()
    {
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "varchar" }
        ]
    };

    private static List<IReadOnlyDictionary<string, object?>> Rows() =>
    [
        new Dictionary<string, object?> { ["id"] = 1, ["region"] = "EU" },
        new Dictionary<string, object?> { ["id"] = 2, ["region"] = "US" },
        new Dictionary<string, object?> { ["id"] = 3, ["region"] = "EU" }
    ];

    private static int[] Ids(string filter) =>
        InMemoryRowFilterEvaluator.FilterRows(Rows(), filter, Meta).Select(r => (int)r["id"]!).ToArray();

    [Fact]
    public void MatchingArity_IsEvaluatedPerColumn()
    {
        Ids("(id, region) IN ((1, 'EU'), (2, 'US'))").ShouldBe([1, 2]);
    }

    [Theory]
    [InlineData("(id, region) IN ((1, 'EU'), (2))")]
    [InlineData("(id, region) IN ((1))")]
    [InlineData("(id, region) IN ((1, 'EU', 'x'))")]
    [InlineData("(id, region) IN (())")]
    [InlineData("NOT ((id, region) IN ((1, 'EU'), (2)))")]
    [InlineData("(id, region) IN ((1, 'EU'), (2)) OR id = 3")]
    public void ArityMismatch_DeniesEveryRow(string filter)
    {
        Ids(filter).ShouldBeEmpty();
    }
}
