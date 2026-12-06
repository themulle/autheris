namespace Autheris.Tests.Unit.Sql;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.Services;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using Xunit;

/// <summary>The process-wide Stage-1 analysis cache: one parse per distinct (engine, limits, token options, text).</summary>
public sealed class SqlStage1AnalysisCacheTests
{
    private static (ISqlEngine Engine, Func<int> Calls) CountingEngine(ISqlEngine? inner = null)
    {
        var calls = 0;
        var target = inner ?? FastSqlEngine.Default;
        var engine = Substitute.For<ISqlEngine>();
        engine.Analyze(Arg.Any<ReadOnlyMemory<char>>(), Arg.Any<SqlTokenSecurityOptions?>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                Interlocked.Increment(ref calls);
                return target.Analyze(ci.ArgAt<ReadOnlyMemory<char>>(0), ci.ArgAt<SqlTokenSecurityOptions?>(1), ci.ArgAt<CancellationToken>(2));
            });
        return (engine, () => Volatile.Read(ref calls));
    }

    [Fact]
    public async Task SameText_SameOptions_IsAnalyzedOnce()
    {
        var cache = new SqlStage1AnalysisCache();
        var (engine, calls) = CountingEngine();

        var first = await cache.AnalyzeAsync(engine, "SELECT a FROM s.t", ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        var second = await cache.AnalyzeAsync(engine, "SELECT a FROM s.t", ClientSqlTokenPolicy.Analysis, CancellationToken.None);

        calls().ShouldBe(1);
        cache.Count.ShouldBe(1);
        second.ShouldBeSameAs(first);
        first.StatementType.ShouldBe(SqlStatementType.Select);
    }

    [Fact]
    public async Task EqualOptionValues_InDifferentInstances_ShareTheEntry()
    {
        var cache = new SqlStage1AnalysisCache();
        var (engine, calls) = CountingEngine();

        await cache.AnalyzeAsync(engine, "SELECT 1", ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        await cache.AnalyzeAsync(engine, "SELECT 1", ClientSqlTokenPolicy.Analysis with { }, CancellationToken.None);

        calls().ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DifferentTexts_NeverShareAnEntry()
    {
        var cache = new SqlStage1AnalysisCache();
        var (engine, calls) = CountingEngine();

        var select = await cache.AnalyzeAsync(engine, "SELECT a FROM s.t", ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        var delete = await cache.AnalyzeAsync(engine, "DELETE FROM s.t", ClientSqlTokenPolicy.Analysis, CancellationToken.None);

        calls().ShouldBe(2);
        select.StatementType.ShouldBe(SqlStatementType.Select);
        delete.StatementType.ShouldBe(SqlStatementType.Delete);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DifferentTokenOptions_NeverShareAnEntry()
    {
        var cache = new SqlStage1AnalysisCache();
        var (engine, calls) = CountingEngine();
        const string sql = "SELECT a FROM s.t WHERE a LIKE 'x' ESCAPE '\\'";

        // accepted without token checks; the cached success must not answer the strict analysis
        await cache.AnalyzeAsync(engine, sql, SqlTokenSecurityOptions.None, CancellationToken.None);
        await Should.ThrowAsync<Exception>(async () => await cache.AnalyzeAsync(engine, sql, ClientSqlTokenPolicy.Analysis, CancellationToken.None));

        calls().ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DifferentEngines_NeverShareAnEntry()
    {
        var cache = new SqlStage1AnalysisCache();
        var (first, firstCalls) = CountingEngine();
        var (second, secondCalls) = CountingEngine();

        await cache.AnalyzeAsync(first, "SELECT 1", ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        await cache.AnalyzeAsync(second, "SELECT 1", ClientSqlTokenPolicy.Analysis, CancellationToken.None);

        firstCalls().ShouldBe(1);
        secondCalls().ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DifferentEngineLimits_NeverShareAnEntry()
    {
        var cache = new SqlStage1AnalysisCache();
        var engine = new FastSqlEngine();
        const string sql = "SELECT ((((((1))))))";

        await cache.AnalyzeAsync(engine, sql, ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        engine.MaxNestingDepth = 2;

        // the stricter limit is applied by a fresh analysis, never answered from the entry made under the looser one
        await Should.ThrowAsync<Exception>(async () => await cache.AnalyzeAsync(engine, sql, ClientSqlTokenPolicy.Analysis, CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FailedAnalysis_IsNeverCached()
    {
        var cache = new SqlStage1AnalysisCache();
        var (engine, calls) = CountingEngine();

        for (var i = 0; i < 2; i++)
        {
            await Should.ThrowAsync<Exception>(async () => await cache.AnalyzeAsync(engine, "SELECT FROM WHERE ((", ClientSqlTokenPolicy.Analysis, CancellationToken.None));
        }

        calls().ShouldBe(2);
        cache.Count.ShouldBe(0);
    }

    [Fact]
    public async Task LongText_IsAnalyzedButNotStored()
    {
        var cache = new SqlStage1AnalysisCache();
        var (engine, calls) = CountingEngine();
        var sql = "SELECT a FROM s.t WHERE a = '" + new string('x', SqlStage1AnalysisCache.MaxCachedStatementChars) + "'";

        await cache.AnalyzeAsync(engine, sql, ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        await cache.AnalyzeAsync(engine, sql, ClientSqlTokenPolicy.Analysis, CancellationToken.None);

        calls().ShouldBe(2);
        cache.Count.ShouldBe(0);
    }

    [Fact]
    public void Capacity_IsBounded()
    {
        new SqlStage1AnalysisCache().Capacity.ShouldBe(SqlStage1AnalysisCache.DefaultCapacity);
    }
}
