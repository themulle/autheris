using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Audit;

/// <summary>
/// Issue #1855: the audit chain critical section is shorter (deferred enlistment, group commit, async tail read) while the chain stays
/// strictly ordered, gap-free and verifiable, and every failure still fails closed.
/// </summary>
public sealed partial class GovernanceRepositoryAuditShutdownTests
{
    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    public async Task Concurrent_tier_a_appends_are_group_committed_into_one_gap_free_valid_chain(string provider)
    {
        var db = new FakeAuditStore();
        var firstInsertStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstInsert = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int inserts = 0;
        db.OnAuditInsertAsync = async _ =>
        {
            if (Interlocked.Increment(ref inserts) == 1)
            {
                firstInsertStarted.TrySetResult();
                await releaseFirstInsert.Task.ConfigureAwait(false);
            }
        };
        await using var repo = CreateRepository(provider, db);

        var first = repo.RecordAuditEventAsync(CreateTierAEntry("group-0"));
        await firstInsertStarted.Task.WaitAsync(TimeSpan.FromSeconds(30));
        var waiting = Enumerable.Range(1, 20).Select(i => repo.RecordAuditEventAsync(CreateTierAEntry("group-" + i))).ToArray();
        releaseFirstInsert.TrySetResult();
        await Task.WhenAll(waiting.Append(first)).WaitAsync(TimeSpan.FromSeconds(30));

        db.PersistedEntriesCount.ShouldBe(21);
        db.GetVerifyRows().Select(r => r.Seq).ShouldBe(Enumerable.Range(1, 21).Select(i => (long)i));
        inserts.ShouldBeLessThan(21, "the appends that queued behind the first one share batches");
        (await CreateRepository(provider, db).VerifyAuditHashChainAsync()).ShouldBeTrue();
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    public async Task Failed_group_commit_fails_every_caller_of_the_batch_and_leaves_no_gap(string provider)
    {
        var db = new FakeAuditStore();
        var firstInsertStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstInsert = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int inserts = 0;
        db.OnAuditInsertAsync = async _ =>
        {
            if (Interlocked.Increment(ref inserts) == 1)
            {
                firstInsertStarted.TrySetResult();
                await releaseFirstInsert.Task.ConfigureAwait(false);
            }
        };
        db.FailAuditInsert = rows => rows.Count > 1 ? new FakeSqlDbException("disk full", "53100") : null;
        await using var repo = CreateRepository(provider, db);

        var first = repo.RecordAuditEventAsync(CreateTierAEntry("ok-1"));
        await firstInsertStarted.Task.WaitAsync(TimeSpan.FromSeconds(30));
        var grouped = Enumerable.Range(1, 5).Select(i => repo.RecordAuditEventAsync(CreateTierAEntry("lost-" + i))).ToArray();
        releaseFirstInsert.TrySetResult();
        await first.WaitAsync(TimeSpan.FromSeconds(30));
        foreach (var t in grouped)
        {
            await Should.ThrowAsync<Exception>(() => t.WaitAsync(TimeSpan.FromSeconds(30)));
        }

        db.FailAuditInsert = null;
        await repo.RecordAuditEventAsync(CreateTierAEntry("ok-2"));

        db.PersistedTraces.ShouldBe(["ok-1", "ok-2"]);
        db.GetVerifyRows().Select(r => r.Seq).ShouldBe([1L, 2L]);
        (await CreateRepository(provider, db).VerifyAuditHashChainAsync()).ShouldBeTrue();
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    public async Task Enlisted_entries_take_the_chain_lock_only_at_commit_after_the_business_work(string provider)
    {
        var db = new FakeAuditStore();
        await using var repo = CreateRepository(provider, db);
        await repo.RecordAuditEventAsync(CreateTierAEntry("before"));

        await using var conn = await repo.OpenConnectionAsync();
        await using var tx = await conn.BeginTransactionAsync();
        db.CommandLog.Clear();
        await repo.EnlistAuditEventAsync(CreateTierAEntry("enlisted-1"), tx);
        await using (var business = conn.CreateCommand())
        {
            business.Transaction = tx;
            business.CommandText = "UPDATE BUSINESS_ROWS SET x = 1";
            await business.ExecuteNonQueryAsync();
        }

        await repo.EnlistAuditEventAsync(CreateTierAEntry("enlisted-2"), tx);
        db.CommandLog.ShouldNotContain(c => IsChainLock(c) || c.Contains("AUDIT_LOG_ENTRIES", StringComparison.Ordinal));

        await repo.CommitTransactionAsync(tx, CancellationToken.None);

        var log = db.CommandLog.ToList();
        int businessAt = log.FindIndex(c => c.Contains("BUSINESS_ROWS", StringComparison.Ordinal));
        int lockAt = log.FindIndex(IsChainLock);
        int insertAt = log.FindIndex(c => c.Contains("INSERT INTO", StringComparison.OrdinalIgnoreCase) && c.Contains("AUDIT_LOG_ENTRIES", StringComparison.Ordinal));
        businessAt.ShouldBeLessThan(lockAt);
        lockAt.ShouldBeLessThan(insertAt);
        log.Skip(lockAt).ShouldNotContain(c => c.StartsWith("sync:", StringComparison.Ordinal), "no synchronous I/O while the chain lock is held");
        db.PersistedTraces.ShouldBe(["before", "enlisted-1", "enlisted-2"]);
        (await CreateRepository(provider, db).VerifyAuditHashChainAsync()).ShouldBeTrue();
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    public async Task Tier_a_append_does_no_synchronous_io_while_holding_the_chain_lock(string provider)
    {
        var db = new FakeAuditStore();
        await using var repo = CreateRepository(provider, db);
        db.CommandLog.Clear();

        await repo.RecordAuditEventAsync(CreateTierAEntry("async-only"));

        var log = db.CommandLog.ToList();
        int lockAt = log.FindIndex(IsChainLock);
        lockAt.ShouldBeGreaterThanOrEqualTo(0);
        log.Skip(lockAt).ShouldNotContain(c => c.StartsWith("sync:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    public async Task Rollback_or_failure_of_a_flushed_enlisted_append_leaves_no_gap(string provider)
    {
        var db = new FakeAuditStore();
        await using var repo = CreateRepository(provider, db);
        await repo.RecordAuditEventAsync(CreateTierAEntry("committed-1"));

        // Rolled back after the rows were appended in the transaction (a crash before the commit has the same effect).
        await using (var conn = await repo.OpenConnectionAsync())
        await using (var tx = await conn.BeginTransactionAsync())
        {
            await repo.EnlistAuditEventAsync(CreateTierAEntry("rolled-back"), tx);
            await repo.FlushDeferredAuditAsync(tx, CancellationToken.None);
            await repo.RollbackTransactionAsync(tx);
        }

        // The append fails inside the commit: the commit is refused and the caller rolls back.
        db.FailAuditInsert = _ => new FakeSqlDbException("connection lost", "08006");
        await using (var conn = await repo.OpenConnectionAsync())
        await using (var tx = await conn.BeginTransactionAsync())
        {
            await repo.EnlistAuditEventAsync(CreateTierAEntry("failed"), tx);
            await Should.ThrowAsync<Exception>(() => repo.CommitTransactionAsync(tx, CancellationToken.None));
            await repo.RollbackTransactionAsync(tx);
        }

        db.FailAuditInsert = null;
        await repo.RecordAuditEventAsync(CreateTierAEntry("committed-2"));

        db.PersistedTraces.ShouldBe(["committed-1", "committed-2"]);
        db.GetVerifyRows().Select(r => r.Seq).ShouldBe([1L, 2L]);
        (await CreateRepository(provider, db).VerifyAuditHashChainAsync()).ShouldBeTrue();
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    public async Task Commit_that_bypasses_the_flush_fails_closed_and_still_appends_the_entries(string provider)
    {
        var db = new FakeAuditStore();
        // No background processor: the out-of-band entries stay queued until the explicit flush below (deterministic, no polling).
        await using var repo = CreateRepository(provider, db, startAuditProcessor: false);

        await using (var conn = await repo.OpenConnectionAsync())
        await using (var tx = await conn.BeginTransactionAsync())
        {
            await repo.EnlistAuditEventAsync(CreateTierAEntry("bypassed"), tx);
            await tx.CommitAsync();
            Should.Throw<AuditUnavailableException>(() => repo.OnTransactionCommitted(tx));
        }

        db.PersistedEntriesCount.ShouldBe(0);
        await repo.FlushAuditChannelAsync();

        db.PersistedTraces.ShouldBe(["bypassed"]);
        (await CreateRepository(provider, db).VerifyAuditHashChainAsync()).ShouldBeTrue();
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    [Trait("Category", "Security")]
    public async Task Flush_before_a_read_dead_letters_queued_entries_when_the_write_fails_instead_of_dropping_them(string provider)
    {
        var db = new FakeAuditStore { FailAuditInsert = _ => new FakeSqlDbException("db offline", "08006") };
        await using var repo = CreateRepository(provider, db, startAuditProcessor: false);
        await repo.RecordAuditEventAsync(CreateTierBEntry("queued-query-record"));

        await repo.FlushAuditChannelAsync();

        db.PersistedEntriesCount.ShouldBe(0);
        db.DeadLetters.Count.ShouldBe(1);
        db.DeadLetters.Single().BatchJson.ShouldContain("queued-query-record");
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    public async Task Grouped_and_enlisted_appends_stamp_the_active_key_id_and_verify_by_key_id(string provider)
    {
        var db = new FakeAuditStore();
        var firstInsertStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstInsert = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int inserts = 0;
        db.OnAuditInsertAsync = async _ =>
        {
            if (Interlocked.Increment(ref inserts) == 1)
            {
                firstInsertStarted.TrySetResult();
                await releaseFirstInsert.Task.ConfigureAwait(false);
            }
        };
        await using var repo = CreateRepository(provider, db, auditKeyId: "k2026");

        var first = repo.RecordAuditEventAsync(CreateTierAEntry("kid-0"));
        await firstInsertStarted.Task.WaitAsync(TimeSpan.FromSeconds(30));
        var grouped = Enumerable.Range(1, 5).Select(i => repo.RecordAuditEventAsync(CreateTierAEntry("kid-" + i))).ToArray();
        releaseFirstInsert.TrySetResult();
        await Task.WhenAll(grouped.Append(first)).WaitAsync(TimeSpan.FromSeconds(30));

        await using (var conn = await repo.OpenConnectionAsync())
        await using (var tx = await conn.BeginTransactionAsync())
        {
            await repo.EnlistAuditEventAsync(CreateTierAEntry("kid-enlisted"), tx);
            await repo.CommitTransactionAsync(tx, CancellationToken.None);
        }

        db.GetVerifyRows().Count.ShouldBe(7);
        db.GetVerifyRows().ShouldAllBe(r => r.KeyId == "k2026");
        (await CreateRepository(provider, db, auditKeyId: "k2026").VerifyAuditHashChainAsync()).ShouldBeTrue();
    }

    private static bool IsChainLock(string command) =>
        command.Contains("pg_advisory_xact_lock", StringComparison.Ordinal) || command.EndsWith("sp_getapplock", StringComparison.Ordinal);
}
