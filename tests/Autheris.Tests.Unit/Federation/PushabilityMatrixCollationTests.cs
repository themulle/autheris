using Autheris.Application.Sql.Federation.Pushdown;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Federation;

/// <summary>A pushed string range or negative filter must not drop rows the federated engine keeps: it needs an exact comparison on every dialect.</summary>
public sealed class PushabilityMatrixCollationTests
{
    private static TableColumn Column(string type, bool exact = false) => new()
    {
        ColumnName = "name",
        DataType = type,
        Meta = exact ? new Dictionary<string, string> { ["exact_compare"] = "true" } : new Dictionary<string, string>()
    };

    [Theory]
    [InlineData(DatabaseDialect.PostgreSql)]
    [InlineData(DatabaseDialect.SqlServer)]
    [InlineData(DatabaseDialect.Oracle)]
    [InlineData(DatabaseDialect.Databricks)]
    [Trait("Category", "Security")]
    public void StringFilter_WithoutExactCompare_IsNotPushed(DatabaseDialect dialect)
    {
        PushabilityMatrix.IsNegativeFilterSafeForDialect(dialect, Column("varchar(40)")).ShouldBeFalse();
        PushabilityMatrix.IsRangeFilterSafeForDialect(dialect, Column("citext")).ShouldBeFalse();
        PushabilityMatrix.IsNegativeFilterSafeForDialect(dialect, null).ShouldBeFalse();
    }

    [Theory]
    [InlineData(DatabaseDialect.PostgreSql)]
    [InlineData(DatabaseDialect.SqlServer)]
    [InlineData(DatabaseDialect.Oracle)]
    public void StringFilter_WithExactCompare_AndNonStringColumns_AreStillPushed(DatabaseDialect dialect)
    {
        PushabilityMatrix.IsNegativeFilterSafeForDialect(dialect, Column("varchar(40)", exact: true)).ShouldBeTrue();
        PushabilityMatrix.IsRangeFilterSafeForDialect(dialect, Column("integer")).ShouldBeTrue();
    }
}
