using System.Data;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Tests.Unit.Persistence.DialectSql;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

[Trait("Category", "Security")]
public sealed class ColumnClassificationStoreSqlTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 7, 10, 0, 0, TimeSpan.Zero);
    private const string ColumnId = "col-1";
    private static readonly string TableId = Guid.NewGuid().ToString("D");

    public static TheoryData<string> Dialects() => DialectKit.Names();

    [Fact]
    public async Task Upsert_Pg_CarriesBlockerAndRankGuard()
    {
        var h = Harness("PostgreSql", blocked: false);

        var result = await h.Store.ApplyAsync(Write(source: ClassificationSource.Ingestion, add: ["PII"], protection: new ProtectionEdit(ProtectionClass.Confidential, "PII")));

        result.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        var code = h.Conn.Commands.Single(c => c.CommandText.StartsWith("INSERT INTO COLUMN_CLASSIFICATIONS", StringComparison.Ordinal));
        code.CommandText.ShouldContain("WHERE NOT (" + GovernanceDomainStore.ColumnClassificationSql.Blocker + ")", Case.Sensitive);
        code.CommandText.ShouldContain("ON CONFLICT (scope, table_column_id, code) DO UPDATE", Case.Sensitive);
        code.CommandText.ShouldEndWith("WHERE " + GovernanceDomainStore.ColumnClassificationSql.RankOf("COLUMN_CLASSIFICATIONS") + " <= @rank AND " + GovernanceDomainStore.ColumnClassificationSql.OwnSourceKeep("COLUMN_CLASSIFICATIONS"), Case.Sensitive);
        code.Parameters.ShouldContain(p => p.Name == "@rank" && Equals(p.Value, 1));
        code.Parameters.ShouldContain(p => p.Name == "@source" && Equals(p.Value, "INGESTION"));
        var protection = h.Conn.Commands.Single(c => c.CommandText.StartsWith("INSERT INTO OBJECT_PROTECTION", StringComparison.Ordinal));
        protection.CommandText.ShouldContain("WHERE NOT (" + GovernanceDomainStore.ColumnClassificationSql.Blocker + ")", Case.Sensitive);
        protection.CommandText.ShouldEndWith("WHERE " + GovernanceDomainStore.ColumnClassificationSql.RankOf("OBJECT_PROTECTION") + " <= @rank AND " + GovernanceDomainStore.ColumnClassificationSql.OwnSourceKeep("OBJECT_PROTECTION"), Case.Sensitive);
    }

    [Fact]
    public async Task Upsert_Ss_MergeMatchedOnlyWhenRankNotHigher()
    {
        var h = Harness("SqlServer", blocked: false);

        await h.Store.ApplyAsync(Write(source: ClassificationSource.Proposal, add: ["PII"], protection: new ProtectionEdit(ProtectionClass.Confidential, null)));

        var code = h.Conn.Commands.Single(c => c.CommandText.StartsWith("MERGE COLUMN_CLASSIFICATIONS", StringComparison.Ordinal));
        code.CommandText.ShouldContain("WHERE NOT (" + GovernanceDomainStore.ColumnClassificationSql.Blocker + ")) AS s", Case.Sensitive);
        code.CommandText.ShouldContain("WHEN MATCHED AND " + GovernanceDomainStore.ColumnClassificationSql.RankOf("t") + " <= @rank AND " + GovernanceDomainStore.ColumnClassificationSql.OwnSourceKeep("t") + " THEN UPDATE", Case.Sensitive);
        code.Parameters.ShouldContain(p => p.Name == "@rank" && Equals(p.Value, 2));
        var protection = h.Conn.Commands.Single(c => c.CommandText.StartsWith("MERGE OBJECT_PROTECTION", StringComparison.Ordinal));
        protection.CommandText.ShouldContain("WHEN MATCHED AND " + GovernanceDomainStore.ColumnClassificationSql.RankOf("t") + " <= @rank AND " + GovernanceDomainStore.ColumnClassificationSql.OwnSourceKeep("t") + " THEN UPDATE", Case.Sensitive);
        protection.CommandText.ShouldContain("WHERE NOT (" + GovernanceDomainStore.ColumnClassificationSql.Blocker + ")) AS s", Case.Sensitive);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task Delete_OwnSourceOnly_FiltersSource(string dialect)
    {
        var h = Harness(dialect, blocked: false);

        await h.Store.ApplyAsync(Write(source: ClassificationSource.Ingestion, remove: ["PII"], ownOnly: true));

        var delete = h.Conn.Commands.Single(c => c.CommandText.StartsWith("DELETE FROM COLUMN_CLASSIFICATIONS", StringComparison.Ordinal));
        delete.CommandText.ShouldContain("(@ownOnly = 0 OR source = @source)", Case.Sensitive);
        delete.CommandText.ShouldContain("NOT (" + GovernanceDomainStore.ColumnClassificationSql.Blocker + ")", Case.Sensitive);
        delete.CommandText.ShouldContain(GovernanceDomainStore.ColumnClassificationSql.RankOf("COLUMN_CLASSIFICATIONS") + " <= @rank", Case.Sensitive);
        delete.Parameters.ShouldContain(p => p.Name == "@ownOnly" && Equals(p.Value, 1));
        delete.Parameters.ShouldContain(p => p.Name == "@source" && Equals(p.Value, "INGESTION"));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task Delete_ExplicitManualRemoval_DoesNotRestrictToOwnSource(string dialect)
    {
        var h = Harness(dialect, blocked: false);

        await h.Store.ApplyAsync(Write(source: ClassificationSource.Admin, remove: ["PII"], ownOnly: false));

        h.Conn.Commands.Single(c => c.CommandText.StartsWith("DELETE FROM COLUMN_CLASSIFICATIONS", StringComparison.Ordinal))
            .Parameters.ShouldContain(p => p.Name == "@ownOnly" && Equals(p.Value, 0));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task Lock_TakesRowLockPerDialect(string dialect)
    {
        var h = Harness(dialect, blocked: false);

        await h.Store.ApplyAsync(Write(source: ClassificationSource.Admin, add: ["PII"]));

        var lockIndex = h.Conn.Commands.FindIndex(c => c.CommandText.Contains("FROM TABLE_COLUMNS", StringComparison.Ordinal));
        var firstWrite = h.Conn.Commands.FindIndex(c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal) || c.CommandText.StartsWith("MERGE ", StringComparison.Ordinal));
        lockIndex.ShouldBeGreaterThanOrEqualTo(0);
        lockIndex.ShouldBeLessThan(firstWrite, "the column row is locked before any write");
        var lockCommand = h.Conn.Commands[lockIndex];
        lockCommand.TransactionSet.ShouldBeTrue();
        if (dialect == "SqlServer")
        {
            lockCommand.CommandText.ShouldContain("WITH (UPDLOCK, HOLDLOCK, ROWLOCK)", Case.Sensitive);
            h.Conn.Commands.ShouldContain(c => c.CommandText == GovernanceDomainStore.ColumnClassificationSql.SetLockTimeoutSsSql);

            // SET LOCK_TIMEOUT is session scoped: the previous value is read first and restored after the last write.
            var read = h.Conn.Commands.FindIndex(c => c.CommandText == GovernanceDomainStore.ColumnClassificationSql.ReadLockTimeoutSsSql);
            var set = h.Conn.Commands.FindIndex(c => c.CommandText == GovernanceDomainStore.ColumnClassificationSql.SetLockTimeoutSsSql);
            var restore = h.Conn.Commands.FindLastIndex(c => c.CommandText.StartsWith("SET LOCK_TIMEOUT ", StringComparison.Ordinal) && c.CommandText != GovernanceDomainStore.ColumnClassificationSql.SetLockTimeoutSsSql);
            var lastWrite = h.Conn.Commands.FindLastIndex(c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal) || c.CommandText.StartsWith("MERGE ", StringComparison.Ordinal));
            read.ShouldBeGreaterThanOrEqualTo(0);
            read.ShouldBeLessThan(set);
            restore.ShouldBeGreaterThan(lastWrite);
        }
        else
        {
            lockCommand.CommandText.ShouldEndWith("FOR UPDATE", Case.Sensitive);
            h.Conn.Commands.ShouldContain(c => c.CommandText == GovernanceDomainStore.ColumnClassificationSql.SetLockTimeoutPgSql);
        }

        h.Conn.Commands.Take(lockIndex).Any(c => c.CommandText.StartsWith("SET ", StringComparison.Ordinal)).ShouldBeTrue("the lock wait is bounded before the lock is taken");
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task DryRun_InAmbientTx_Throws(string dialect)
    {
        var h = Harness(dialect, blocked: false);

        await h.Store.ExecuteInTransactionAsync(async ct =>
        {
            await Should.ThrowAsync<InvalidOperationException>(() => h.Store.ApplyAsync(Write(source: ClassificationSource.Admin, add: ["PII"], dryRun: true), ct));
        });

        h.Conn.Commands.ShouldNotContain(c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal) || c.CommandText.StartsWith("MERGE ", StringComparison.Ordinal));
        h.Writer.BumpCalls.ShouldBe(0);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task DryRun_Standalone_ReportsOutcomeWithoutBumpNotifyOrPublish(string dialect)
    {
        var h = Harness(dialect, blocked: false);

        var result = await h.Store.ApplyAsync(Write(source: ClassificationSource.Admin, add: ["PII"], dryRun: true));

        result.Outcome.ShouldBe(ColumnWriteOutcome.Applied, "a dry run returns the outcome a real write would");
        h.Conn.Commands.ShouldNotContain(c => c.CommandText.Contains("GOVERNANCE_EPOCHS", StringComparison.Ordinal));
        h.Writer.BumpCalls.ShouldBe(0);
        h.Writer.PublishCalls.ShouldBe(0);
        h.Notifier.Events.ShouldBeEmpty();
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task NoWriter_FailsClosed(string dialect)
    {
        var conn = DialectKit.Of(dialect).NewConnection();
        var store = new GovernanceDomainStore(Dialect(dialect, conn), new FakeTimeProvider(FixedNow));

        await Should.ThrowAsync<NotSupportedException>(() => store.ApplyAsync(Write(source: ClassificationSource.Admin, add: ["PII"])));

        conn.Commands.ShouldBeEmpty("nothing is written or read before the writer check");
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public void EveryWriteStatement_ContainsSharedRankExpression(string dialect)
    {
        var sqlServer = dialect == "SqlServer";
        foreach (var statement in GovernanceDomainStore.ColumnClassificationSql.AllWriteStatements(sqlServer))
        {
            statement.ShouldContain("WHEN 'INGESTION' THEN 1 WHEN 'PROPOSAL' THEN 2 ELSE 3 END", Case.Sensitive);
            statement.ShouldContain("NOT (" + GovernanceDomainStore.ColumnClassificationSql.Blocker + ")", Case.Sensitive);
            // One expression only: every CASE of the statement is the shared rank expression.
            Count(statement, "CASE ").ShouldBe(Count(statement, "WHEN 'INGESTION' THEN 1 WHEN 'PROPOSAL' THEN 2 ELSE 3 END"));
            if (statement.StartsWith("INSERT INTO", StringComparison.Ordinal) || statement.StartsWith("MERGE ", StringComparison.Ordinal))
            {
                // An automated writer never replaces an equal-rank row of another source.
                statement.ShouldContain("(@ownOnly = 0 OR ", Case.Sensitive);
            }

            statement.ShouldNotContain("'ADMIN'");
            statement.ShouldNotContain("'OWNER'");
        }

        var probe = GovernanceDomainStore.ColumnClassificationSql.BlockedProbeSql;
        probe.ShouldContain(GovernanceDomainStore.ColumnClassificationSql.RankOf("bc"), Case.Sensitive);
        probe.ShouldContain(GovernanceDomainStore.ColumnClassificationSql.RankOf("bp"), Case.Sensitive);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task Skipped_TouchesNoRow_NoBumpNoNotify(string dialect)
    {
        var h = Harness(dialect, blocked: true);

        var result = await h.Store.ApplyAsync(Write(source: ClassificationSource.Ingestion, add: ["PII"], remove: ["FINANCIAL"], protection: new ProtectionEdit(ProtectionClass.Internal, null), ownOnly: true));

        result.Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
        result.After.ShouldBe(result.Before);
        var writes = h.Conn.Commands.Where(c => c.Kind == "NonQuery" && (c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal)
            || c.CommandText.StartsWith("MERGE ", StringComparison.Ordinal) || c.CommandText.StartsWith("DELETE FROM", StringComparison.Ordinal))).ToList();
        writes.Count.ShouldBe(3, "code upsert, code delete and protection upsert were issued, each carrying the blocker so they touch no row");
        writes.ShouldAllBe(c => c.CommandText.Contains("NOT (" + GovernanceDomainStore.ColumnClassificationSql.Blocker + ")", StringComparison.Ordinal));
        h.Conn.Commands.ShouldNotContain(c => c.CommandText.Contains("GOVERNANCE_EPOCHS", StringComparison.Ordinal));
        h.Writer.BumpCalls.ShouldBe(0);
        h.Writer.PublishCalls.ShouldBe(0);
        h.Notifier.Events.ShouldBeEmpty();
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task Applied_BumpsEpochAndCatalog_ThenNotifiesAndPublishesAfterCommit(string dialect)
    {
        var h = Harness(dialect, blocked: false);

        var result = await h.Store.ApplyAsync(Write(source: ClassificationSource.Admin, add: ["PII"]));

        result.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        h.Conn.Commands.ShouldContain(c => c.CommandText.Contains("GOVERNANCE_EPOCHS", StringComparison.Ordinal));
        h.Writer.BumpCalls.ShouldBe(1);
        h.Writer.PublishCalls.ShouldBe(1);
        h.Writer.LastScope.ShouldBe(TenantA.Value);
        h.Notifier.Events.Count.ShouldBe(1);
        h.Notifier.Events[0].TableId.ShouldBe(Guid.Parse(TableId));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task Applied_InAmbientTx_DefersNotifyAndPublishUntilCommit(string dialect)
    {
        var h = Harness(dialect, blocked: false);

        await h.Store.ExecuteInTransactionAsync(async ct =>
        {
            var result = await h.Store.ApplyAsync(Write(source: ClassificationSource.Admin, add: ["PII"]), ct);

            result.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
            h.Writer.PublishCalls.ShouldBe(0, "the catalog publish waits for the outermost commit");
            h.Notifier.Events.ShouldBeEmpty("cache notification waits for the outermost commit");
        });

        h.Writer.PublishCalls.ShouldBe(1);
        h.Notifier.Events.Count.ShouldBe(1);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task BumpFailure_PropagatesAndPublishesNothing(string dialect)
    {
        var h = Harness(dialect, blocked: false);
        h.Writer.FailBump = true;

        await Should.ThrowAsync<InvalidOperationException>(() => h.Store.ApplyAsync(Write(source: ClassificationSource.Admin, add: ["PII"])));

        h.Writer.PublishCalls.ShouldBe(0);
        h.Notifier.Events.ShouldBeEmpty();
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task UnknownColumn_ReturnsColumnNotFound_WithoutWrites(string dialect)
    {
        var conn = DialectKit.Of(dialect).NewConnection();
        conn.ScalarResult = 1;
        var writer = new RecordingCatalogWriter();
        var store = new GovernanceDomainStore(Dialect(dialect, conn), new FakeTimeProvider(FixedNow), columnCatalogWriter: writer);

        var result = await store.ApplyAsync(Write(source: ClassificationSource.Admin, add: ["PII"]));

        result.Outcome.ShouldBe(ColumnWriteOutcome.ColumnNotFound);
        conn.Commands.ShouldNotContain(c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal) || c.CommandText.StartsWith("MERGE ", StringComparison.Ordinal));
        writer.BumpCalls.ShouldBe(0);
    }

    [Theory]
    [InlineData("manual")]
    [InlineData("product")]
    [InlineData("")]
    public async Task UnknownSource_IsRejectedBeforeAnyStatement(string source)
    {
        var h = Harness("PostgreSql", blocked: false);

        await Should.ThrowAsync<ArgumentException>(() => h.Store.ApplyAsync(Write(source: source, add: ["PII"])));

        h.Conn.Commands.ShouldBeEmpty();
    }

    [Fact]
    public async Task SetCodes_DeletesOtherRowsOfTheScopeWithTheSameGuard()
    {
        var h = Harness("PostgreSql", blocked: false);

        await h.Store.ApplyAsync(Write(source: ClassificationSource.Admin, set: ["PII", "FINANCIAL"]));

        var delete = h.Conn.Commands.Single(c => c.CommandText.StartsWith("DELETE FROM COLUMN_CLASSIFICATIONS", StringComparison.Ordinal));
        delete.CommandText.ShouldContain("AND code NOT IN (@keep0,@keep1)", Case.Sensitive);
        delete.CommandText.ShouldContain("NOT (" + GovernanceDomainStore.ColumnClassificationSql.Blocker + ")", Case.Sensitive);
        h.Conn.Commands.Count(c => c.CommandText.StartsWith("INSERT INTO COLUMN_CLASSIFICATIONS", StringComparison.Ordinal)).ShouldBe(2);
    }

    [Fact]
    public async Task TableUpsert_Pg_HasRankGuardAndOwnSourceKeep()
    {
        var h = TableHarness("PostgreSql", nonQuery: 1);

        var result = await h.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Ingestion, ProtectionClass.Internal, ownOnly: true));

        result.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        var upsert = h.Conn.Commands.Single(c => c.CommandText.StartsWith("INSERT INTO OBJECT_PROTECTION", StringComparison.Ordinal));
        upsert.CommandText.ShouldContain("ON CONFLICT (tenant_id, table_id, column_name) DO UPDATE", Case.Sensitive);
        upsert.CommandText.ShouldContain("source = EXCLUDED.source", Case.Sensitive);
        upsert.CommandText.ShouldEndWith("WHERE " + GovernanceDomainStore.ColumnClassificationSql.RankOf("OBJECT_PROTECTION") + " <= @rank AND " + GovernanceDomainStore.ColumnClassificationSql.OwnSourceKeep("OBJECT_PROTECTION"), Case.Sensitive);
        upsert.Parameters.ShouldContain(p => p.Name == "@rank" && Equals(p.Value, 1));
        upsert.Parameters.ShouldContain(p => p.Name == "@source" && Equals(p.Value, "INGESTION"));
        upsert.Parameters.ShouldContain(p => p.Name == "@ownOnly" && Equals(p.Value, 1));
    }

    [Fact]
    public async Task TableUpsert_Ss_MatchedClauseGuarded()
    {
        var h = TableHarness("SqlServer", nonQuery: 1);

        await h.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Proposal, ProtectionClass.Internal));

        var merge = h.Conn.Commands.Single(c => c.CommandText.StartsWith("MERGE OBJECT_PROTECTION", StringComparison.Ordinal));
        merge.CommandText.ShouldContain("WHEN MATCHED AND " + GovernanceDomainStore.ColumnClassificationSql.RankOf("t") + " <= @rank AND " + GovernanceDomainStore.ColumnClassificationSql.OwnSourceKeep("t") + " THEN UPDATE", Case.Sensitive);
        merge.CommandText.ShouldContain("source = @source", Case.Sensitive);
        merge.Parameters.ShouldContain(p => p.Name == "@rank" && Equals(p.Value, 2));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public void TableUpsert_HasNoColumnBlocker(string dialect)
    {
        foreach (var statement in GovernanceDomainStore.ColumnClassificationSql.AllTableWriteStatements(dialect == "SqlServer"))
        {
            statement.ShouldNotContain("EXISTS", Case.Sensitive);
            statement.ShouldNotContain("COLUMN_CLASSIFICATIONS", Case.Sensitive);
            statement.ShouldNotContain("bc.", Case.Sensitive);
            statement.ShouldNotContain("bp.", Case.Sensitive);
            statement.ShouldContain("WHEN 'INGESTION' THEN 1 WHEN 'PROPOSAL' THEN 2 ELSE 3 END", Case.Sensitive);
            statement.ShouldNotContain("'ADMIN'");
            statement.ShouldNotContain("'OWNER'");
        }
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task TableLock_Pg_ForUpdate_Ss_UpdlockHoldlock(string dialect)
    {
        var h = TableHarness(dialect, nonQuery: 1);

        await h.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Admin, ProtectionClass.Internal));

        var lockIndex = h.Conn.Commands.FindIndex(c => c.CommandText.Contains("FROM TABLES", StringComparison.Ordinal));
        var firstWrite = h.Conn.Commands.FindIndex(c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal) || c.CommandText.StartsWith("MERGE ", StringComparison.Ordinal));
        lockIndex.ShouldBeGreaterThanOrEqualTo(0);
        lockIndex.ShouldBeLessThan(firstWrite, "the table row is locked before any write");
        var lockCommand = h.Conn.Commands[lockIndex];
        lockCommand.TransactionSet.ShouldBeTrue();
        if (dialect == "SqlServer")
        {
            lockCommand.CommandText.ShouldContain("WITH (UPDLOCK, HOLDLOCK, ROWLOCK)", Case.Sensitive);
            h.Conn.Commands.ShouldContain(c => c.CommandText == GovernanceDomainStore.ColumnClassificationSql.SetLockTimeoutSsSql);
            var restore = h.Conn.Commands.FindLastIndex(c => c.CommandText.StartsWith("SET LOCK_TIMEOUT ", StringComparison.Ordinal) && c.CommandText != GovernanceDomainStore.ColumnClassificationSql.SetLockTimeoutSsSql);
            restore.ShouldBeGreaterThan(h.Conn.Commands.FindLastIndex(c => c.CommandText.StartsWith("MERGE ", StringComparison.Ordinal)));
        }
        else
        {
            lockCommand.CommandText.ShouldEndWith("FOR UPDATE", Case.Sensitive);
            h.Conn.Commands.ShouldContain(c => c.CommandText == GovernanceDomainStore.ColumnClassificationSql.SetLockTimeoutPgSql);
        }

        h.Conn.Commands.Take(lockIndex).Any(c => c.CommandText.StartsWith("SET ", StringComparison.Ordinal)).ShouldBeTrue("the lock wait is bounded before the lock is taken");
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task RedundantClear_GuardedByRankAndOwnSource(string dialect)
    {
        var h = TableHarness(dialect, nonQuery: 1, overrides: [["email", "INTERNAL"]]);

        var result = await h.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Ingestion, ProtectionClass.Confidential, ownOnly: true));

        result.ClearedColumns.ShouldBe(["email"]);
        var clear = h.Conn.Commands.Single(c => c.CommandText.StartsWith("UPDATE OBJECT_PROTECTION SET protection_class = NULL", StringComparison.Ordinal));
        clear.CommandText.ShouldEndWith(GovernanceDomainStore.ColumnClassificationSql.TableCleanupGuard, Case.Sensitive);
        clear.CommandText.ShouldContain(GovernanceDomainStore.ColumnClassificationSql.RankOf("OBJECT_PROTECTION") + " <= @rank", Case.Sensitive);
        clear.CommandText.ShouldContain("(@ownOnly = 0 OR source = @source)", Case.Sensitive);
        clear.Parameters.ShouldContain(p => p.Name == "@rank" && Equals(p.Value, 1));
        clear.Parameters.ShouldContain(p => p.Name == "@ownOnly" && Equals(p.Value, 1));
        clear.Parameters.ShouldContain(p => p.Name == "@source" && Equals(p.Value, "INGESTION"));
        clear.Parameters.ShouldContain(p => p.Name == "@declared" && Equals(p.Value, (int)ProtectionClass.Confidential));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task RedundantDelete_GuardedByRankAndOwnSource(string dialect)
    {
        var h = TableHarness(dialect, nonQuery: 1, overrides: [["email", "INTERNAL"]]);

        await h.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Proposal, ProtectionClass.Confidential));

        var delete = h.Conn.Commands.Single(c => c.CommandText.StartsWith("DELETE FROM OBJECT_PROTECTION", StringComparison.Ordinal) && c.CommandText.Contains("mask_category IS NULL", StringComparison.Ordinal));
        delete.CommandText.ShouldEndWith(GovernanceDomainStore.ColumnClassificationSql.TableCleanupGuard, Case.Sensitive);
        delete.CommandText.ShouldContain("(@ownOnly = 0 OR source = @source)", Case.Sensitive);
        delete.Parameters.ShouldContain(p => p.Name == "@rank" && Equals(p.Value, 2));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task TableWrite_CleanupCandidates_AreReadAfterTheLock_AndOnlyWhenApplied(string dialect)
    {
        var applied = TableHarness(dialect, nonQuery: 1, overrides: [["email", "INTERNAL"], ["ssn", "SECRET"]]);

        var result = await applied.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Admin, ProtectionClass.Confidential));

        result.ClearedColumns.ShouldBe(["email"], "a column override above the declared table class is not redundant");
        var lockIndex = applied.Conn.Commands.FindIndex(c => c.CommandText.Contains("FROM TABLES", StringComparison.Ordinal));
        var candidates = applied.Conn.Commands.FindIndex(c => c.CommandText == GovernanceDomainStore.ColumnClassificationSql.ReadColumnOverridesSql);
        candidates.ShouldBeGreaterThan(lockIndex);

        var skipped = TableHarness(dialect, nonQuery: 0, overrides: [["email", "INTERNAL"]]);
        var skippedResult = await skipped.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Ingestion, ProtectionClass.Confidential, ownOnly: true));

        skippedResult.Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
        skippedResult.ClearedColumns.ShouldBeEmpty();
        skipped.Conn.Commands.ShouldNotContain(c => c.CommandText == GovernanceDomainStore.ColumnClassificationSql.ReadColumnOverridesSql, "no cleanup after a skipped upsert");
        skipped.Conn.Commands.ShouldNotContain(c => c.CommandText.Contains("GOVERNANCE_EPOCHS", StringComparison.Ordinal));
        skipped.Notifier.Events.ShouldBeEmpty();
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task TableWrite_Applied_BumpsEpochAndNotifies_DryRunDoesNot(string dialect)
    {
        var real = TableHarness(dialect, nonQuery: 1);
        (await real.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Admin, ProtectionClass.Internal))).Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        real.Conn.Commands.ShouldContain(c => c.CommandText.Contains("GOVERNANCE_EPOCHS", StringComparison.Ordinal));
        real.Notifier.Events.Count.ShouldBe(1);
        real.Notifier.Events[0].TableId.ShouldBe(Guid.Parse(TableId));

        var dry = TableHarness(dialect, nonQuery: 1);
        (await dry.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Admin, ProtectionClass.Internal, dryRun: true))).Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        dry.Conn.Commands.ShouldNotContain(c => c.CommandText.Contains("GOVERNANCE_EPOCHS", StringComparison.Ordinal));
        dry.Notifier.Events.ShouldBeEmpty();

        var ambient = TableHarness(dialect, nonQuery: 1);
        await ambient.Store.ExecuteInTransactionAsync(async ct =>
            await Should.ThrowAsync<InvalidOperationException>(() => ambient.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Admin, ProtectionClass.Internal, dryRun: true), ct)));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task TableWrite_MissingTable_ReturnsNotFoundWithoutWrites(string dialect)
    {
        var h = TableHarness(dialect, nonQuery: 1, tableExists: false);

        var result = await h.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Admin, ProtectionClass.Internal));

        result.Outcome.ShouldBe(ColumnWriteOutcome.ColumnNotFound);
        h.Conn.Commands.ShouldNotContain(c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal) || c.CommandText.StartsWith("MERGE ", StringComparison.Ordinal) || c.CommandText.StartsWith("DELETE", StringComparison.Ordinal));
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task TableWrite_ClearingTheRow_UsesTheGuardedDelete_AndSameStateIsNoChange(string dialect)
    {
        var clear = TableHarness(dialect, nonQuery: 1, before: ["INTERNAL", null, "ADMIN"]);
        (await clear.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Admin, null))).Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        var delete = clear.Conn.Commands.Single(c => c.CommandText.StartsWith("DELETE FROM OBJECT_PROTECTION", StringComparison.Ordinal) && c.CommandText.Contains("column_name = ''", StringComparison.Ordinal));
        delete.CommandText.ShouldContain(GovernanceDomainStore.ColumnClassificationSql.RankOf("OBJECT_PROTECTION") + " <= @rank", Case.Sensitive);

        var same = TableHarness(dialect, nonQuery: 1, before: ["INTERNAL", null, "ADMIN"]);
        (await same.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Admin, ProtectionClass.Internal))).Outcome.ShouldBe(ColumnWriteOutcome.NoChange);

        var sourceOnly = TableHarness(dialect, nonQuery: 1, before: ["INTERNAL", null, "ADMIN"]);
        (await sourceOnly.Store.ApplyTableProtectionAsync(TableWrite(ClassificationSource.Owner, ProtectionClass.Internal))).Outcome.ShouldBe(ColumnWriteOutcome.Applied, "a source-only change is a change");
    }

    [Theory]
    [InlineData("manual")]
    [InlineData("")]
    public async Task TableWrite_UnknownSource_IsRejectedBeforeAnyStatement(string source)
    {
        var h = TableHarness("PostgreSql", nonQuery: 1);

        await Should.ThrowAsync<ArgumentException>(() => h.Store.ApplyTableProtectionAsync(TableWrite(source, ProtectionClass.Internal)));

        h.Conn.Commands.ShouldBeEmpty();
    }

    private static TableProtectionWrite TableWrite(string source, ProtectionClass? declared, bool ownOnly = false, bool dryRun = false) =>
        new(TenantA, Guid.Parse(TableId), new ObjectProtection(declared), declared ?? ProtectionClass.Confidential, source, "system:test", ownOnly, dryRun, FixedNow);

    /// <summary>Reader queue of one table write: the locked table row, the Before row, then the cleanup candidates (class column of each override).</summary>
    private static (GovernanceDomainStore Store, RecordingDbConnection Conn, RecordingNotifier Notifier) TableHarness(
        string dialect, int nonQuery, string[][]? overrides = null, bool tableExists = true, string?[]? before = null)
    {
        var conn = DialectKit.Of(dialect).NewConnection();
        conn.ScalarResult = 1;
        conn.NonQueryResult = nonQuery;
        conn.EnqueueReader(tableExists ? Table(["id"], new[] { TableId }) : Table(["id"]));
        conn.EnqueueReader(before is null
            ? Table(["protection_class", "mask_category", "source"])
            : Table(["protection_class", "mask_category", "source"], before.Select(static b => b!).ToArray()));
        conn.EnqueueReader(Table(["column_name", "protection_class"], (overrides ?? []).ToArray()));
        var notifier = new RecordingNotifier();
        var store = new GovernanceDomainStore(Dialect(dialect, conn), new FakeTimeProvider(FixedNow), notifier, columnCatalogWriter: new RecordingCatalogWriter());
        return (store, conn, notifier);
    }

    private static int Count(string text, string needle)
    {
        var count = 0;
        for (var i = text.IndexOf(needle, StringComparison.Ordinal); i >= 0; i = text.IndexOf(needle, i + needle.Length, StringComparison.Ordinal))
        {
            count++;
        }

        return count;
    }

    private static ColumnClassificationWrite Write(
        string source,
        string[]? add = null,
        string[]? remove = null,
        string[]? set = null,
        ProtectionEdit? protection = null,
        bool ownOnly = false,
        bool dryRun = false) =>
        new(TenantA, TenantA.Value, ColumnId, source, "system:test", set, add ?? [], remove ?? [], protection, ownOnly, dryRun, FixedNow);

    private static IGovernanceSqlDialect Dialect(string dialect, RecordingDbConnection conn) =>
        dialect == "SqlServer" ? new SqlServerGovernanceDialect(() => conn) : new PostgreSqlGovernanceDialect(() => conn);

    /// <summary>
    /// Reader queue of one ApplyAsync: the locked column row, the Before codes, the Before protection (a tenant is set), then the After codes and protection.
    /// The blocker probe answers 1 (a higher-ranked row exists) when blocked, otherwise 0; every other scalar answers 1.
    /// </summary>
    private static (GovernanceDomainStore Store, RecordingDbConnection Conn, RecordingCatalogWriter Writer, RecordingNotifier Notifier) Harness(string dialect, bool blocked)
    {
        var conn = DialectKit.Of(dialect).NewConnection();
        conn.ScalarResult = 1;
        conn.ScalarFor = sql => sql.StartsWith("SELECT CASE WHEN (", StringComparison.Ordinal) ? (blocked ? 1 : 0) : null;
        conn.NonQueryResult = blocked ? 0 : 1;
        conn.EnqueueReader(Table(["table_id", "column_name"], new[] { TableId, "email" }));
        conn.EnqueueReader(Table(["scope", "code", "source"]));
        conn.EnqueueReader(Table(["protection_class", "mask_category", "source"]));
        if (!blocked)
        {
            conn.EnqueueReader(Table(["scope", "code", "source"], new[] { TenantA.Value, "PII", "ADMIN" }));
            conn.EnqueueReader(Table(["protection_class", "mask_category", "source"]));
        }

        var writer = new RecordingCatalogWriter();
        var notifier = new RecordingNotifier();
        var store = new GovernanceDomainStore(Dialect(dialect, conn), new FakeTimeProvider(FixedNow), notifier, columnCatalogWriter: writer);
        return (store, conn, writer, notifier);
    }

    private static DataTable Table(string[] columns, params string[][] rows)
    {
        var table = new DataTable();
        foreach (var column in columns)
        {
            table.Columns.Add(column, typeof(string));
        }

        foreach (var row in rows)
        {
            table.Rows.Add(row.Cast<object>().ToArray());
        }

        return table;
    }

    private sealed class RecordingCatalogWriter : IColumnCatalogVersionWriter
    {
        public int BumpCalls { get; private set; }

        public int PublishCalls { get; private set; }

        public string? LastScope { get; private set; }

        public bool FailBump { get; set; }

        public Task<ColumnCatalogBump> BumpInTxAsync(System.Data.Common.DbConnection conn, System.Data.Common.DbTransaction tx, string tableColumnId, CancellationToken ct)
        {
            BumpCalls++;
            return FailBump
                ? Task.FromException<ColumnCatalogBump>(new InvalidOperationException("bump failed"))
                : Task.FromResult(new ColumnCatalogBump(null, new Autheris.Application.Catalog.CatalogVersion(1, 1)));
        }

        public Task PublishAsync(ColumnCatalogBump bump, string scope, CancellationToken ct)
        {
            PublishCalls++;
            LastScope = scope;
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingNotifier : IGovernanceChangeNotifier
    {
        public List<GovernanceChangeEvent> Events { get; } = [];

        public Task NotifyAsync(GovernanceChangeEvent change, CancellationToken ct = default)
        {
            Events.Add(change);
            return Task.CompletedTask;
        }

        public IDisposable Subscribe(Action<GovernanceChangeEvent> handler) => new Noop();

        private sealed class Noop : IDisposable
        {
            public void Dispose()
            {
            }
        }
    }
}
