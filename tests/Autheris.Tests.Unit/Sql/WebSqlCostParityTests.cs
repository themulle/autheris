namespace Autheris.Tests.Unit.Sql;

using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Sql.Interfaces;
using Autheris.Tests.Unit.Governance;
using Shouldly;
using Xunit;

/// <summary>
/// Analyze and execution share one cost path: per statement and per caller, the estimate, the ceiling and the admit decision match.
/// </summary>
public sealed class WebSqlCostParityTests
{
    private const string T = "demo.main.t";

    public static IEnumerable<object?[]> Cases()
    {
        (string Sql, long? Size, long? Offset)[] statements =
        [
            ($"SELECT id FROM {T} LIMIT 5000", null, null),
            ($"SELECT id FROM {T} ORDER BY id", 50, 0),
            ($"SELECT id FROM {T} ORDER BY id", 50, 200),
            ($"SELECT region, COUNT(*) FROM {T} GROUP BY region LIMIT 100", null, null),
            ($"SELECT a.id FROM {T} a JOIN {T} b ON a.id = b.id LIMIT 100", null, null),
            ($"SELECT id FROM {T} WHERE id IN (SELECT id FROM {T} WHERE amount > 10) LIMIT 10", null, null),
            ($"SELECT id FROM {T} ORDER BY id LIMIT 20", 50, 0),
            ($"SELECT id FROM {T}", null, null),
            ($"SELECT id FROM {T} WHERE region = 'x' ORDER BY id", 50, 0),
        ];
        foreach (var sid in new[] { SqlCostParityHarness.Big, SqlCostParityHarness.Small, SqlCostParityHarness.Tiny })
        {
            foreach (var (sql, size, offset) in statements)
            {
                yield return [sql, sid, size, offset];
            }
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [MemberData(nameof(Cases))]
    public async Task ParityAcrossCallers_AnalyzeNeverAdmitsWhatExecutionDenies(string sql, string sid, long? pageSize, long? pageOffset)
    {
        var harness = new SqlCostParityHarness();
        var page = pageSize is { } size ? new SqlPageWindow(pageOffset ?? 0, (int)size, 1) : null;

        var executed = await harness.ExecuteAsync(sql, sid, page);
        var analyzed = await harness.AnalyzeAsync(sql, sid, pageSize, pageOffset);

        analyzed.EstimatedCost.ShouldBe(executed.EstimatedCost);
        analyzed.MaxAllowedCost.ShouldBe(executed.MaxAllowedCost);
        analyzed.IsWithinCostLimit.ShouldBe(executed.Outcome != QueryCostOutcome.OverCost);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TinyCallerPageSize5000_ParityAndRowCap()
    {
        var harness = new SqlCostParityHarness();
        var sql = $"SELECT id FROM {T} ORDER BY id";

        var executed = await harness.ExecuteAsync(sql, SqlCostParityHarness.Tiny, new SqlPageWindow(0, 5000, 1));
        var analyzed = await harness.AnalyzeAsync(sql, SqlCostParityHarness.Tiny, 5000, 0);

        // The caller's row cap is 100: the page is clamped to it, so both sides price 100 rows (1 + 0.5 * 100), never 5000.
        executed.EstimatedCost.ShouldBe(51);
        analyzed.EstimatedCost.ShouldBe(51);
        analyzed.Paged.ShouldBeTrue();
        analyzed.IsWithinCostLimit.ShouldBe(executed.Outcome != QueryCostOutcome.OverCost);
    }
}
