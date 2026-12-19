namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Data;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence.Catalog;
using Shouldly;
using Xunit;

public sealed class CatalogBatchUpsertRollbackTests
{
    [Fact]
    public async Task SafeRollbackAsync_uses_CancellationToken_None_and_swallows_rollback_exceptions()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var tx = new RecordingRollbackTransaction(throwOnRollback: true);

        await CatalogBatchUpsertHelper.SafeRollbackAsync(tx, cts.Token);

        tx.RollbackCalled.ShouldBeTrue();
        tx.ObservedToken.ShouldBe(CancellationToken.None);
    }

    private sealed class RecordingRollbackTransaction(bool throwOnRollback) : DbTransaction
    {
        public bool RollbackCalled { get; private set; }
        public CancellationToken ObservedToken { get; private set; } = new(canceled: true);
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
        protected override DbConnection? DbConnection => null;
        public override void Commit() { }
        public override void Rollback() => RollbackCalled = true;
        public override Task RollbackAsync(CancellationToken cancellationToken = default)
        {
            RollbackCalled = true;
            ObservedToken = cancellationToken;
            if (throwOnRollback)
            {
                throw new InvalidOperationException("connection already broken");
            }

            return Task.CompletedTask;
        }
    }
}
