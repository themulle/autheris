namespace Autheris.Tests.Integration;

using System;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using Shouldly;
using Xunit;

/// <summary>
/// Proves that the catalog dump of a fresh base (<c>governance_base_v3</c>) is able to see the security-relevant objects (audit trigger,
/// audit function body, CHECK and unique constraints), and that the append-only audit guard of the base rejects UPDATE, DELETE and TRUNCATE.
/// (The v2 equivalence with the retired v1 chain ended with the v3 re-baseline, issue #1785.) The dialect subclasses supply the SQL.
/// </summary>
[Trait("Category", "Security")]
public abstract class GovernanceRebaselineEquivalenceTestsBase
{
    protected sealed record TestDb(string ConnectionString, Func<ValueTask> Dispose);

    protected abstract string Engine { get; }
    protected abstract string AuditTable { get; }
    protected abstract string DropAuditTriggerSql { get; }
    protected abstract string AlterAuditFunctionBodySql { get; }
    protected abstract string DropCheckConstraintSql { get; }
    protected abstract string DropUniqueIndexSql { get; }
    protected abstract string TruncateAuditSql { get; }

    protected abstract Task<TestDb?> NewDbAsync();
    protected abstract Task ApplyAsync(string connectionString);

    /// <summary>Applies only the shipped base SQL (no history row, no forward step), i.e. exactly what the retired base plus its steps folded into.</summary>
    protected abstract Task ApplyBaseOnlyAsync(string connectionString);
    protected abstract Task ExecAsync(string connectionString, string sql);
    protected abstract Task<long> CountAsync(string connectionString, string sql);

    protected abstract string CheckpointTable { get; }

    /// <summary>Calls the definer-rights purge routine with an unbounded sequence and a batch of 100.</summary>
    protected abstract string PurgeRoutineSql { get; }

    /// <summary>Deletes every audit row on one owner session that sets the purge flag itself (PostgreSQL: transaction-local setting; SQL Server: session context).</summary>
    protected abstract string FlaggedDeleteSql { get; }

    private string InsertCheckpointSql(long firstSurvivingSeq, string survivingPrevHash) =>
        $"INSERT INTO {CheckpointTable} (id, first_surviving_seq, surviving_prev_hash, purged_count, purged_through_utc, created_at, signature) "
        + $"VALUES ('cp-{firstSurvivingSeq}-{survivingPrevHash}', {firstSurvivingSeq}, '{survivingPrevHash}', {firstSurvivingSeq - 1}, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'sig')";

    private string InsertAuditSql(string id, int seq) =>
        $"INSERT INTO {AuditTable} (id, occurred_at, event_type, actor_sid, target_table, decision, trace_id, details_json, prev_hash, entry_hash, tenant_id, seq) "
        + $"VALUES ('{id}', '2026-01-01T00:00:00Z', 'E', 'S-1', 'T', 'Allow', 'trace', '{{}}', 'p', 'h{seq}', 'tenant-a', {seq})";

    private async Task WithDbAsync(Func<TestDb, Task> body)
    {
        var db = await NewDbAsync();
        if (db is null)
        {
            return; // no Docker on this machine (the fixture fails the run when containers are required)
        }

        try
        {
            await body(db);
        }
        finally
        {
            await db.Dispose();
        }
    }

    private async Task<string[]> DumpOfFreshNewBaseAsync(TestDb db)
    {
        // The legacy chain ends where the folded base starts; forward steps added after the re-baseline are covered by their own migration tests.
        await ApplyBaseOnlyAsync(db.ConnectionString);
        return await GovernanceCatalogDump.DumpAsync(Engine, db.ConnectionString);
    }

    private Task AssertDumpDetectsAsync(string mutationSql, string expectedFragment) => WithDbAsync(async db =>
    {
        var before = await DumpOfFreshNewBaseAsync(db);

        await ExecAsync(db.ConnectionString, mutationSql);
        var after = await GovernanceCatalogDump.DumpAsync(Engine, db.ConnectionString);

        after.ShouldNotBe(before, "the catalog dump must see the change");
        var diff = GovernanceCatalogDump.Diff(before, after, "before", "after");
        diff.ShouldContain(expectedFragment, Case.Insensitive);
    });

    [Fact]
    public Task CatalogDump_DetectsDroppedAuditTrigger() => AssertDumpDetectsAsync(DropAuditTriggerSql, "trg_audit_append_only");

    [Fact]
    public Task CatalogDump_DetectsAlteredAuditFunctionBody() => AssertDumpDetectsAsync(AlterAuditFunctionBodySql, "append");

    [Fact]
    public async Task CatalogDump_DetectsDroppedCheckOrUniqueConstraint()
    {
        await AssertDumpDetectsAsync(DropCheckConstraintSql, "object_kind");
        await AssertDumpDetectsAsync(DropUniqueIndexSql, "ux_tables_natural_ci");
    }

    [Fact]
    public Task FreshNewBase_AuditUpdateDeleteTruncate_AreRejected_AndPurgeAuthorizedDeleteWorks() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await ApplyAsync(cs);
        await ExecAsync(cs, InsertAuditSql("a1", 1));
        await ExecAsync(cs, InsertAuditSql("a2", 2));
        var count = $"SELECT COUNT(*) FROM {AuditTable}";

        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, $"UPDATE {AuditTable} SET decision = 'Deny' WHERE id = 'a1'"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, $"DELETE FROM {AuditTable} WHERE id = 'a1'"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, TruncateAuditSql));
        (await CountAsync(cs, count)).ShouldBe(2, "the rejected statements changed nothing");
        (await CountAsync(cs, $"SELECT COUNT(*) FROM {AuditTable} WHERE decision = 'Allow'")).ShouldBe(2);

        // Without a purge checkpoint the purge routine fails closed and nothing can be deleted, not even with the purge flag.
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, PurgeRoutineSql));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, FlaggedDeleteSql));
        (await CountAsync(cs, count)).ShouldBe(2);

        await ExecAsync(cs, InsertCheckpointSql(2, "p"));
        await ExecAsync(cs, PurgeRoutineSql);
        (await CountAsync(cs, count)).ShouldBe(1, "the routine deletes exactly the prefix below the checkpoint");
        (await CountAsync(cs, $"SELECT COUNT(*) FROM {AuditTable} WHERE seq = 2")).ShouldBe(1);

        // The flag set by a session itself never deletes a row at or above the checkpoint, and a plain delete stays rejected.
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, FlaggedDeleteSql));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, $"DELETE FROM {AuditTable} WHERE id = 'a2'"));
        (await CountAsync(cs, count)).ShouldBe(1);
    });

    [Fact]
    public Task PurgeRoutine_FailsClosed_WhenTheCheckpointDoesNotMatchTheChain() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await ApplyAsync(cs);
        await ExecAsync(cs, InsertAuditSql("a1", 1));
        await ExecAsync(cs, InsertAuditSql("a2", 2));
        await ExecAsync(cs, InsertCheckpointSql(2, "forged"));

        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, PurgeRoutineSql));
        (await CountAsync(cs, $"SELECT COUNT(*) FROM {AuditTable}")).ShouldBe(2);
    });

    [Fact]
    public Task Ledgers_RejectUpdateAndDelete() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await ApplyAsync(cs);
        await ExecAsync(cs, InsertCheckpointSql(5, "p"));

        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, $"UPDATE {CheckpointTable} SET first_surviving_seq = 99"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, $"DELETE FROM {CheckpointTable}"));
        (await CountAsync(cs, $"SELECT COUNT(*) FROM {CheckpointTable} WHERE first_surviving_seq = 5")).ShouldBe(1);
    });
}
