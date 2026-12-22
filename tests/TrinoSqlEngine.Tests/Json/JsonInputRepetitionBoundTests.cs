namespace TrinoSqlEngine.Tests.Json;

using System.Security;
using Xunit;
using static TrinoSqlEngine.Tests.Json.JsonFunctionTestSupport;

/// <summary>
/// Dialects that guard a JSON call repeat its input. The repetition is bounded before emission, so nested calls are refused with a governed
/// error instead of growing the text exponentially.
/// </summary>
[Trait("Category", "SqlGate")]
public sealed class JsonInputRepetitionBoundTests
{
    private static string Nested(int depth, string leaf = "d.Payload")
    {
        string expression = leaf;
        for (int i = 0; i < depth; i++)
        {
            expression = $"JSON_VALUE({expression}, '$.a')";
        }

        return $"SELECT {expression} AS v FROM dbo.Docs d";
    }

    public static TheoryData<TargetSqlDialect> RepeatingDialects => new() { TargetSqlDialect.SqlServer, TargetSqlDialect.DuckDb };

    [Theory]
    [MemberData(nameof(RepeatingDialects))]
    public void ModerateNesting_StillCompiles(TargetSqlDialect dialect)
    {
        Assert.NotEmpty(Compile(dialect, Nested(5)).Sql);
    }

    [Theory]
    [MemberData(nameof(RepeatingDialects))]
    public void DeepNesting_IsRefusedBeforeEmission_WithLittleAllocation(TargetSqlDialect dialect)
    {
        string sql = Nested(40);
        Compile(dialect, Nested(2)); // warm up
        long before = GC.GetAllocatedBytesForCurrentThread();
        var watch = System.Diagnostics.Stopwatch.StartNew();

        Assert.ThrowsAny<SecurityException>(() => Compile(dialect, sql));

        watch.Stop();
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2), $"took {watch.Elapsed}");
        Assert.True(allocated < 64L * 1024 * 1024, $"allocated {allocated} bytes");
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.DuckDb)]
    public void JsonInsideGreatest_AndGreatestInsideJson_AreBoundedTogether(TargetSqlDialect dialect)
    {
        string json = "d.Payload";
        string greatestOuter = json;
        for (int i = 0; i < 6; i++)
        {
            greatestOuter = $"greatest(JSON_VALUE({greatestOuter}, '$.a'), 'x')";
        }

        Assert.ThrowsAny<SecurityException>(() => Compile(dialect, $"SELECT {greatestOuter} AS v FROM dbo.Docs d"));

        string jsonOuter = json;
        for (int i = 0; i < 6; i++)
        {
            jsonOuter = $"JSON_VALUE(greatest({jsonOuter}, 'x'), '$.a')";
        }

        Assert.ThrowsAny<SecurityException>(() => Compile(dialect, $"SELECT {jsonOuter} AS v FROM dbo.Docs d"));
    }

    [Fact]
    public void JsonExists_NestedInsideJsonValue_IsBounded()
    {
        string expression = "d.Payload";
        for (int i = 0; i < 40; i++)
        {
            expression = $"JSON_VALUE({expression}, '$.a')";
        }

        Assert.ThrowsAny<SecurityException>(() => Compile(TargetSqlDialect.DuckDb, $"SELECT JSON_EXISTS({expression}, '$.b') AS v FROM dbo.Docs d"));
    }

    [Fact]
    public void DialectsThatEmitTheInputOnce_AreUnaffected()
    {
        Assert.NotEmpty(Compile(TargetSqlDialect.PostgreSql, Nested(12)).Sql);
    }
}
