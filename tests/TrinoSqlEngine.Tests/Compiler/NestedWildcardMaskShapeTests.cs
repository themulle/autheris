using System.Diagnostics;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>Nested derived tables with several wildcards per level stay cheap to analyse and bounded in width.</summary>
public class NestedWildcardMaskShapeTests
{
    private static string NestedWildcards(int depth, int stars)
    {
        var list = string.Join(",", Enumerable.Repeat("*", stars));
        var source = "orders";
        for (var i = 0; i < depth; i++)
        {
            source = $"(SELECT {list} FROM {source}) a";
        }

        return $"SELECT {list} FROM {source}";
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(6)]
    [InlineData(10)]
    [InlineData(12)]
    public async Task Nested_wildcards_complete_quickly_with_bounded_allocation(int depth)
    {
        var harness = new ClientListHarness();
        var sql = NestedWildcards(depth, 5);

        var task = Task.Run(() =>
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            var clock = Stopwatch.StartNew();
            string outcome;
            try
            {
                harness.Compile(TargetSqlDialect.PostgreSql, sql);
                outcome = "compiled";
            }
            catch (System.Security.SecurityException)
            {
                // a limit refusal (width, nesting depth) is an acceptable outcome for generated input
                outcome = "limit";
            }
            catch (Exception ex)
            {
                outcome = ex.GetType().Name + ": " + ex.Message;
            }

            return (outcome, clock.ElapsedMilliseconds, GC.GetAllocatedBytesForCurrentThread() - before);
        });

        var (outcome, elapsedMs, allocated) = await task.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.True(outcome is "compiled" or "limit", outcome);
        Assert.True(elapsedMs < 10_000, $"took {elapsedMs} ms");
        Assert.True(allocated < 512L * 1024 * 1024, $"allocated {allocated} bytes");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Expanded_wildcard_width_beyond_the_cap_is_a_typed_limit_error()
    {
        var harness = new ClientListHarness();
        var sql = NestedWildcards(8, 5);

        var task = Task.Run(() => Record.Exception(() => harness.Compile(TargetSqlDialect.PostgreSql, sql)));

        var limit = Assert.IsType<SqlLimitExceededException>(await task.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Equal(SqlLimitKind.OutputColumns, limit.Kind);
    }
}
