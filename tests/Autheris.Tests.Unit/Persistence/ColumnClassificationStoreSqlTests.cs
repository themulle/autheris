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
        code.CommandText.ShouldContain("WHERE NOT (" + ColumnClassificationSql.Blocker + ")", Case.Sensitive);
        code.CommandText.ShouldContain("ON CONFLICT (scope, table_column_id, code) DO UPDATE", Case.Sensitive);
        code.CommandText.ShouldEndWith("WHERE " + ColumnClassificationSql.RankOf("COLUMN_CLASSIFICATIONS") + " <= @rank AND " + ColumnClassificationSql.OwnSourceKeep("COLUMN_CLASSIFICATIONS"), Case.Sensitive);
        code.Parameters.ShouldContain(p => p.Name == "@rank" && Equals(p.Value, 1));
        code.Parameters.ShouldContain(p => p.Name == "@source" && Equals(p.Value, "INGESTION"));
        var protection = h.Conn.Commands.Single(c => c.CommandText.StartsWith("INSERT INTO OBJECT_PROTECTION", StringComparison.Ordinal));
        protection.CommandText.ShouldContain("WHERE NOT (" + ColumnClassificationSql.Blocker + ")", Case.Sensitive);
        protection.CommandText.ShouldEndWith("WHERE " + ColumnClassificationSql.RankOf("OBJECT_PROTECTION") + " <= @rank AND " + ColumnClassificationSql.OwnSourceKeep("OBJECT_PROTECTION"), Case.Sensitive);
    }

    [Fact]
    public async Task Upsert_Ss_MergeMatchedOnlyWhenRankNotHigher()
    {
        var h = Harness("SqlServer", blocked: false);

        await h.Store.ApplyAsync(Write(source: ClassificationSource.Proposal, add: ["PII"], protection: new ProtectionEdit(ProtectionClass.Confidential, null)));

        var code = h.Conn.Commands.Single(c => c.CommandText.StartsWith("MERGE COLUMN_CLASSIFICATIONS", StringComparison.Ordinal));
        code.CommandText.ShouldContain("WHERE NOT (" + ColumnClassificationSql.Blocker + ")) AS s", Case.Sensitive);
        code.CommandText.ShouldContain("WHEN MATCHED AND " + ColumnClassificationSql.RankOf("t") + " <= @rank AND " + ColumnClassificationSql.OwnSourceKeep("t") + " THEN UPDATE", Case.Sensitive);
        code.Parameters.ShouldContain(p => p.Name == "@rank" && Equals(p.Value, 2));
        var protection = h.Conn.Commands.Single(c => c.CommandText.StartsWith("MERGE OBJECT_PROTECTION", StringComparison.Ordinal));
        protection.CommandText.ShouldContain("WHEN MATCHED AND " + ColumnClassificationSql.RankOf("t") + " <= @rank AND " + ColumnClassificationSql.OwnSourceKeep("t") + " THEN UPDATE", Case.Sensitive);
        protection.CommandText.ShouldContain("WHERE NOT (" + ColumnClassificationSql.Blocker + ")) AS s", Case.Sensitive);
    }

    [Theory]
    [MemberData(nameof(Dialects))]
    public async Task Delete_OwnSourceOnly_FiltersSource(string dialect)
    {
        var h = Harness(dialect, blocked: false);

        await h.Store.ApplyAsync(Write(source: ClassificationSource.Ingestion, remove: ["PII"], ownOnly: true));

        var delete = h.Conn.Commands.Single(c => c.CommandText.StartsWith("DELETE FROM COLUMN_CLASSIFICATIONS", StringComparison.Ordinal));
        delete.CommandText.ShouldContain("(@ownOnly = 0 OR source = @source)", Case.Sensitive);
        delete.CommandText.ShouldContain("NOT (" + ColumnClassificationSql.Blocker + ")", Case.Sensitive);
        delete.CommandText.ShouldContain(ColumnClassificationSql.RankOf("COLUMN_CLASSIFICATIONS") + " <= @rank", Case.Sensitive);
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
            h.Conn.Commands.ShouldContain(c => c.CommandText == ColumnClassificationSql.SetLockTimeoutSsSql);

            // SET LOCK_TIMEOUT is session scoped: the previous value is read first and restored after the last write.
            var read = h.Conn.Commands.FindIndex(c => c.CommandText == ColumnClassificationSql.ReadLockTimeoutSsSql);
            var set = h.Conn.Commands.FindIndex(c => c.CommandText == ColumnClassificationSql.SetLockTimeoutSsSql);
            var restore = h.Conn.Commands.FindLastIndex(c => c.CommandText.StartsWith("SET LOCK_TIMEOUT ", StringComparison.Ordinal) && c.CommandText != ColumnClassificationSql.SetLockTimeoutSsSql);
            var lastWrite = h.Conn.Commands.FindLastIndex(c => c.CommandText.StartsWith("INSERT INTO", StringComparison.Ordinal) || c.CommandText.StartsWith("MERGE ", StringComparison.Ordinal));
            read.ShouldBeGreaterThanOrEqualTo(0);
            read.ShouldBeLessThan(set);
            restore.ShouldBeGreaterThan(lastWrite);
        }
        else
        {
            lockCommand.CommandText.ShouldEndWith("FOR UPDATE", Case.Sensitive);
            h.Conn.Commands.ShouldContain(c => c.CommandText == ColumnClassificationSql.SetLockTimeoutPgSql);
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
        foreach (var statement in ColumnClassificationSql.AllWriteStatements(sqlServer))
        {
            statement.ShouldContain("WHEN 'INGESTION' THEN 1 WHEN 'PROPOSAL' THEN 2 ELSE 3 END", Case.Sensitive);
            statement.ShouldContain("NOT (" + ColumnClassificationSql.Blocker + ")", Case.Sensitive);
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

        var probe = ColumnClassificationSql.BlockedProbeSql;
        probe.ShouldContain(ColumnClassificationSql.RankOf("bc"), Case.Sensitive);
        probe.ShouldContain(ColumnClassificationSql.RankOf("bp"), Case.Sensitive);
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
        writes.ShouldAllBe(c => c.CommandText.Contains("NOT (" + ColumnClassificationSql.Blocker + ")", StringComparison.Ordinal));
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
        delete.CommandText.ShouldContain("NOT (" + ColumnClassificationSql.Blocker + ")", Case.Sensitive);
        h.Conn.Commands.Count(c => c.CommandText.StartsWith("INSERT INTO COLUMN_CLASSIFICATIONS", StringComparison.Ordinal)).ShouldBe(2);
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
