namespace Autheris.Tests.Integration;

using System;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Tests.Integration.Persistence.LegacyGovernanceBase;
using Shouldly;
using Xunit;

/// <summary>
/// Proves that the folded base <c>governance_base_v2</c> creates exactly what the retired base plus its 59 steps created (catalog dump and seed
/// rows), that the catalog dump is able to see the security-relevant objects (audit trigger, audit function body, CHECK and unique constraints),
/// and that the append-only audit guard of the new base rejects UPDATE, DELETE and TRUNCATE. The dialect subclasses supply the SQL.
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

    /// <summary>Deletes every audit row on one session that carries the purge authorisation (PostgreSQL: transaction-local setting; SQL Server: session context).</summary>
    protected abstract Task PurgeAuthorizedDeleteAsync(string connectionString);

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

    [Fact]
    public Task FreshNewBase_CatalogAndSeedsEqualLegacyBasePlusAllSteps() => WithDbAsync(async fresh =>
    {
        var newDump = await DumpOfFreshNewBaseAsync(fresh);

        var legacy = await NewDbAsync();
        legacy.ShouldNotBeNull();
        try
        {
            await LegacyGovernanceSchemaBuilder.BuildAsync(Engine, legacy.ConnectionString, LegacyGovernanceSchemaBuilder.LastLegacyVersion, writeHistory: false);
            var legacyDump = await GovernanceCatalogDump.DumpAsync(Engine, legacy.ConnectionString);

            newDump.ShouldContain(l => l.Contains("trg_audit_append_only", StringComparison.Ordinal), "the audit trigger is part of the dump (negative control)");
            newDump.ShouldContain(l => l.StartsWith("[seeds]", StringComparison.Ordinal), "the seed rows are part of the dump (negative control)");
            GovernanceCatalogDump.AssertEqual(legacyDump, newDump, "legacy base + steps", "new base");
        }
        finally
        {
            await legacy.Dispose();
        }
    });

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
        await AssertDumpDetectsAsync(DropUniqueIndexSql, "ux_tables_natural");
    }

    [Fact]
    public Task FreshNewBase_AuditUpdateDeleteTruncate_AreRejected_AndPurgeAuthorizedDeleteWorks() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await ApplyAsync(cs);
        await ExecAsync(cs, InsertAuditSql("a1", 1));
        var count = $"SELECT COUNT(*) FROM {AuditTable}";

        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, $"UPDATE {AuditTable} SET decision = 'Deny' WHERE id = 'a1'"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, $"DELETE FROM {AuditTable} WHERE id = 'a1'"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, TruncateAuditSql));
        (await CountAsync(cs, count)).ShouldBe(1, "the rejected statements changed nothing");
        (await CountAsync(cs, $"SELECT COUNT(*) FROM {AuditTable} WHERE decision = 'Allow'")).ShouldBe(1);

        await PurgeAuthorizedDeleteAsync(cs);
        (await CountAsync(cs, count)).ShouldBe(0, "the purge-authorised delete works");

        // The authorisation is scoped to its transaction/session: a later plain delete is rejected again.
        await ExecAsync(cs, InsertAuditSql("a2", 2));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, $"DELETE FROM {AuditTable} WHERE id = 'a2'"));
        (await CountAsync(cs, count)).ShouldBe(1);
    });
}
