namespace Autheris.Tests.Unit.Sql.ResultCache;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Shouldly;
using Xunit;

/// <summary>The usage fact of a read books the rows the caller really received: a page of a cached result, an aborted stream.</summary>
public sealed class GovernedSqlExecutorResultCacheUsageTests
{
    [Fact]
    public async Task Paged_reads_book_the_rows_of_the_page_for_the_filling_call_and_for_cache_hits()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5);

        var page1 = await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1));
        var page2 = await pipeline.RunAsync(nextToken: page1.Page!.NextToken);
        var page3 = await pipeline.RunAsync(nextToken: page2.Page!.NextToken);

        pipeline.Usage.Facts.Select(f => f.Rows).ShouldBe([2, 2, 1]);
        pipeline.Usage.Facts.ShouldAllBe(f => f.RowsMeasured);
    }

    [Fact]
    public async Task A_read_the_client_abandons_books_the_rows_it_delivered()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5);
        int read = 0;

        await Should.ThrowAsync<OperationCanceledException>(() => pipeline.RunAsync(
            participate: false,
            writer: async (reader, token) =>
            {
                while (await reader.ReadAsync(token))
                {
                    if (++read == 2)
                    {
                        throw new OperationCanceledException();
                    }
                }
            }));

        var fact = pipeline.Usage.Facts.ShouldHaveSingleItem();
        fact.Rows.ShouldBe(2);
        fact.RowsMeasured.ShouldBeTrue();
    }

    [Fact]
    public async Task A_read_that_fails_before_any_row_books_nothing()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 5);

        await Should.ThrowAsync<InvalidOperationException>(() => pipeline.RunAsync(
            participate: false,
            writer: (_, _) => throw new InvalidOperationException("boom")));

        pipeline.Usage.Facts.ShouldBeEmpty();
    }
}
