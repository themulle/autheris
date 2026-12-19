using System.Collections.Immutable;
using System.Data;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Sql;

public sealed class GovernedSqlExecutorStreamingTests
{
    private static DataTable CreateRows(int count)
    {
        var dt = new DataTable();
        dt.Columns.Add("id", typeof(int));
        for (var i = 1; i <= count; i++)
        {
            dt.Rows.Add(i);
        }

        return dt;
    }

    [Fact]
    public async Task StreamRowsWithExecutorAsync_EarlyBreak_CancelsAndAwaitsProducerBeforeDispose()
    {
        var producerCanceled = false;
        var producerExited = false;
        var observedRowCount = 0;

        var stream = GovernedSqlExecutor.StreamRowsWithExecutorAsync(
            async (writeRows, token) =>
            {
                try
                {
                    using var table = CreateRows(10);
                    using var reader = table.CreateDataReader();
                    await writeRows(reader, new GovernedResultInfo([], ImmutableArray<bool>.Empty), token);
                }
                catch (OperationCanceledException)
                {
                    producerCanceled = true;
                    throw;
                }
                finally
                {
                    producerExited = true;
                }
            },
            CancellationToken.None);

        await foreach (var _ in stream)
        {
            observedRowCount++;
            if (observedRowCount == 2)
            {
                break;
            }
        }

        observedRowCount.ShouldBe(2);
        producerCanceled.ShouldBeTrue();
        producerExited.ShouldBeTrue();
    }

    [Fact]
    public async Task StreamRowsWithExecutorAsync_EarlyBreakWhileProducerFaults_DoesNotMaskBreakOrLeakTask()
    {
        var producerExited = false;

        var stream = GovernedSqlExecutor.StreamRowsWithExecutorAsync(
            async (writeRows, token) =>
            {
                try
                {
                    using var table = CreateRows(5);
                    using var reader = table.CreateDataReader();
                    await writeRows(reader, new GovernedResultInfo([], ImmutableArray<bool>.Empty), token);
                }
                finally
                {
                    producerExited = true;
                }

                throw new InvalidOperationException("Producer fault after consumer stopped.");
            },
            CancellationToken.None);

        var count = 0;
        await foreach (var _ in stream)
        {
            count++;
            break;
        }

        count.ShouldBe(1);
        producerExited.ShouldBeTrue();
    }
}
