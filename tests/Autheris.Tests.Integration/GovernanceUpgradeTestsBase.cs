namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Autheris.Tests.Integration.Persistence.LegacyGovernanceBase;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #388 (WP-388-3, plan D-10): upgrade-path, adoption, concurrency, lock-timeout, history-integrity, per-step drift and
/// least-privilege tests against the real PostgreSQL and SQL Server engines, plus the re-baseline rejection of legacy databases (issue #1585).
/// The shipped catalogue holds only the frozen base <c>governance_base_v3</c>, so a test-only step <c>0002_test_add_probe_column</c>
/// (one additive nullable column on CONSENTS) is injected through the internal seam to exercise the step machinery.
/// The dialect subclasses supply the SQL; the assertions are identical so that both engines are held to the same contract.
/// </summary>
[Trait("Category", "Security")]
public abstract partial class GovernanceUpgradeTestsBase
{
    protected const string ProbeColumn = "probe_388";
    private const string StepName = "test_add_probe_column";

    protected sealed record TestDb(string ConnectionString, Func<ValueTask> Dispose);

    protected abstract string Engine { get; }
    protected abstract string ConsentsTable { get; }
    protected abstract string ProbeColumnType { get; }
    protected abstract string AddProbeColumnSql { get; }
    protected abstract string ProbeColumnCountSql { get; }
    protected abstract string TriggerCountSql { get; }

    /// <summary>
    /// Number of columns of the governance schema named like a column of the retired tenant dimension (<c>tenant_id</c>, <c>owner_tenant_id</c>,
    /// <c>tenant_key</c>, <c>doc_tenant_id</c>, <c>tenant_scope</c>, <c>prior_tenant_id</c>, <c>event_tenant_id</c>).
    /// </summary>
    protected abstract string TenantColumnCountSql { get; }
    protected abstract string AuditHashesSql { get; }
    protected abstract string FingerprintSql { get; }
    protected abstract string DropSomeBaselineTableSql { get; }
    protected abstract string ForeignOldShapeTableSql { get; }
    protected abstract string HistoryTableCountSql { get; }

    /// <summary>The literal of a true boolean column (<c>TRUE</c> on PostgreSQL, <c>1</c> on SQL Server).</summary>
    protected abstract string TrueLiteral { get; }

    protected abstract Task<TestDb?> NewDbAsync();
    protected abstract Task ExecAsync(string connectionString, string sql);
    protected abstract Task<string> QueryAsync(string connectionString, string sql);

    /// <summary>
    /// Runs the engine runner with the given options; the step set is the whole shipped catalogue plus <paramref name="extra"/>.
    /// <paramref name="stepCap"/> ignores shipped steps above that version (a database as an older build created it).
    /// </summary>
    protected abstract Task RunAsync(
        string connectionString,
        GovernanceMigrationMode mode,
        IReadOnlyList<MigrationStep>? extra = null,
        bool allowNewer = false,
        int lockTimeoutSeconds = 300,
        bool requireLeastPrivilege = false,
        List<string>? log = null,
        List<string>? trace = null,
        int? stepCap = null);

    /// <summary>Creates the current-schema database through the real catalogue and seeds consents, catalog metadata and a verified audit chain.</summary>
    protected abstract Task SeedV150Async(string connectionString);

    /// <summary>A foreign (non-table) object that collides with a late statement of the base, so a base batch fails after earlier batches ran.</summary>
    protected abstract string ConflictingObjectSql { get; }

    protected abstract string DropConflictingObjectSql { get; }

    /// <summary>Number of tables other than the migration history table.</summary>
    protected abstract string NonHistoryTableCountSql { get; }

    /// <summary>Opens the store on the upgraded database (catalogue plus <paramref name="extra"/>) and verifies the audit chain and anchor.</summary>
    protected abstract Task<bool> AuditChainVerifiesAsync(string connectionString, IReadOnlyList<MigrationStep> extra);

    protected abstract Task<IAsyncDisposable> HoldSchemaLockAsync(string connectionString);

    /// <summary>A login that can read the schema; with <paramref name="writeOnHistory"/> it can also write the history table (excess privilege).</summary>
    protected abstract Task<(string ConnectionString, Func<Task> Cleanup)> CreateReadOnlyLoginAsync(TestDb db, bool writeOnHistory);

    /// <summary>Version of the synthetic probe step: one past the newest embedded step, so the catalogue stays gap-free as steps are added.</summary>
    private int ProbeVersion => SqlMigrationStep.LoadEmbedded(Engine).Select(s => s.Version).DefaultIfEmpty(1).Max() + 1;

    protected MigrationStep ProbeStep(string seed = "v1", Action? onApply = null, bool wrongNullability = false)
    {
        var sql = AddProbeColumnSql;
        return new MigrationStep(
            ProbeVersion,
            StepName,
            SqlMigrationStep.ComputeChecksum(Engine, ProbeVersion, StepName, seed + sql),
            ctx =>
            {
                onApply?.Invoke();
                using var cmd = ctx.Connection.CreateCommand();
                cmd.Transaction = ctx.Transaction;
                cmd.CommandText = sql;
                cmd.ExecuteNonQuery();
                return Task.CompletedTask;
            },
            Transactional: true)
        {
            ShapeDelta = new GovernanceSchemaShapeDelta(
            [
                new ShapeOp("addColumn", ConsentsTable, Column: new SchemaColumn(ProbeColumn, ProbeColumnType, SchemaTypeFamily.String, Nullable: !wrongNullability))
            ])
        };
    }

    /// <summary>Tampers the checksum of history row 1, runs <paramref name="run"/> expecting a fail-closed drift exception, and restores the row.</summary>
    private async Task<GovernanceSchemaDriftException> TamperBaseChecksumAsync(string cs, Func<Task> run)
    {
        var original = await QueryAsync(cs, "SELECT checksum FROM autheris_schema_migrations WHERE version = 1");
        await ExecAsync(cs, "UPDATE autheris_schema_migrations SET checksum = 'tampered' WHERE version = 1");
        try
        {
            return await Should.ThrowAsync<GovernanceSchemaDriftException>(run);
        }
        finally
        {
            await ExecAsync(cs, "UPDATE autheris_schema_migrations SET checksum = '" + original + "' WHERE version = 1");
        }
    }

    private async Task<long> CountAsync(string cs, string sql) => long.Parse(await QueryAsync(cs, sql), System.Globalization.CultureInfo.InvariantCulture);

    protected static async Task SeedCoreAsync(IGovernanceRepository repository, Func<Task> flushAudit)
    {
        var tableId = Guid.NewGuid();
        var identifier = new TableIdentifier("src388", "dbo", "readings");
        await repository.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = tableId, DisplayName = "readings", TableName = "readings", SchemaName = "dbo", SourceType = "PostgreSql", SourceName = "src388" },
            Identifier = identifier,
            Columns = [new TableColumn { TableId = tableId, ColumnName = "client_id", DataType = "varchar" }],
            PrimaryKeyColumns = ["client_id"]
        });
        await repository.CreateConsentAsync(new Consent
        {
            TableId = tableId,
            TableIdentifier = identifier,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.Group,
            GranteeSid = new Sid("S-1-388-READERS"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = [new ConsentColumnRule { ColumnName = "client_id", AccessLevel = ColumnAccessLevel.Clear }]
        });
        for (var i = 0; i < 25; i++)
        {
            await repository.RecordAuditEventAsync(new AuditLogEntry
            {
                EventType = "UPGRADE_388",
                ActorSid = new Sid("S-1-388-" + i),
                TargetTable = "dbo.t",
                TraceId = Guid.NewGuid().ToString("N")
            });
        }

        await flushAudit();
        (await repository.VerifyAuditHashChainAsync()).ShouldBeTrue("the seeded v1.5.0 audit chain must verify before the upgrade");
    }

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

    /// <summary>A database that holds exactly the frozen base (step 1, applied by the real catalogue).</summary>
    private async Task MigrateBaselineAsync(TestDb db) => await RunAsync(db.ConnectionString, GovernanceMigrationMode.Apply);

    /// <summary>
    /// A database whose history carries only the base row (version 1): the whole catalogue is applied and the forward-step rows are removed,
    /// which models an older build whose catalogue ended at the base. Used where the test is about the base row itself.
    /// </summary>
    private async Task MigrateBaseOnlyHistoryAsync(TestDb db)
    {
        await MigrateBaselineAsync(db);
        await ExecAsync(db.ConnectionString, "DELETE FROM autheris_schema_migrations WHERE version > 1");
    }

    [Fact]
    public Task I388_T_04_Upgrade_FromV150Baseline_AppliesAllSteps_KeepsData_AuditChainAndAnchorVerify_AndTriggerEnabled() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await SeedV150Async(cs);
        var consents = await CountAsync(cs, $"SELECT COUNT(*) FROM {ConsentsTable}");
        var auditCount = await CountAsync(cs, "SELECT COUNT(*) FROM audit_log_entries");
        var auditHashes = await QueryAsync(cs, AuditHashesSql);
        var triggersBefore = await CountAsync(cs, TriggerCountSql);
        consents.ShouldBe(1);
        auditCount.ShouldBeGreaterThanOrEqualTo(25);
        triggersBefore.ShouldBeGreaterThan(0);
        var step = ProbeStep();

        await RunAsync(cs, GovernanceMigrationMode.Apply, [step]);

        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations WHERE version = " + ProbeVersion + " AND name = '" + StepName + "' AND checksum = '" + step.Checksum + "'")).ShouldBe(1);
        (await CountAsync(cs, ProbeColumnCountSql)).ShouldBe(1);
        (await CountAsync(cs, $"SELECT COUNT(*) FROM {ConsentsTable}")).ShouldBe(consents);
        (await CountAsync(cs, "SELECT COUNT(*) FROM audit_log_entries")).ShouldBe(auditCount);
        (await QueryAsync(cs, AuditHashesSql)).ShouldBe(auditHashes, "no step may read or rewrite audit rows");
        (await CountAsync(cs, TriggerCountSql)).ShouldBe(triggersBefore, "the append-only audit triggers stay enabled");
        (await AuditChainVerifiesAsync(cs, [step])).ShouldBeTrue("the audit hash chain and anchor verify after the upgrade");

        // A second run and a Verify run are no-ops on the upgraded database.
        await RunAsync(cs, GovernanceMigrationMode.Apply, [step]);
        await RunAsync(cs, GovernanceMigrationMode.Verify, [step]);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(ProbeVersion);
    });

    [Fact]
    public Task I388_T_05_Adoption_PreV150Database_WithHistory_FailsUnsupportedBase_AndExecutesNoDdl() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaseOnlyHistoryAsync(db);
        await ExecAsync(cs, DropSomeBaselineTableSql); // an older shape that still carries the 0001 history row
        var before = await QueryAsync(cs, FingerprintSql);
        var trace = new List<string>();

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep()], trace: trace));

        ex.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        trace.ShouldBeEmpty("no DDL and no step may run on an unsupported base");
        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before, "the catalog is byte-identical before and after");
        (await CountAsync(cs, ProbeColumnCountSql)).ShouldBe(0);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(1);
    });

    [Fact]
    public Task I388_T_05_Adoption_PreV150Database_WithoutHistory_FailsUnsupportedBase_AndExecutesNoDdl() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await ExecAsync(cs, ForeignOldShapeTableSql);
        var before = await QueryAsync(cs, FingerprintSql);
        var trace = new List<string>();

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep()], trace: trace));

        ex.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        trace.ShouldBeEmpty();
        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before);
        (await CountAsync(cs, HistoryTableCountSql)).ShouldBe(0, "not even the history table is created before the schema is accepted");
    });

    [Fact]
    public Task I388_T_08_ConcurrentRunners_ExactlyOneApplies_OthersVerifyOnly() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);
        var applied = 0;
        var step = ProbeStep(onApply: () => System.Threading.Interlocked.Increment(ref applied));
        var start = new TaskCompletionSource();

        var runs = Enumerable.Range(0, 3).Select(_ => Task.Run(async () =>
        {
            await start.Task;
            await RunAsync(cs, GovernanceMigrationMode.Apply, [step]);
        })).ToArray();
        start.SetResult();
        await Task.WhenAll(runs);

        applied.ShouldBe(1);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(ProbeVersion);
        (await CountAsync(cs, ProbeColumnCountSql)).ShouldBe(1);
    });

    [Fact]
    public Task I388_T_08_LockTimeout_FailsClosed_NoDdl() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);
        var before = await QueryAsync(cs, FingerprintSql);
        var trace = new List<string>();

        await using (await HoldSchemaLockAsync(cs))
        {
            var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(
                () => RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep()], lockTimeoutSeconds: 1, trace: trace));

            ex.Code.ShouldBe(GovernanceMigrationCodes.LockTimeout);
            trace.ShouldBeEmpty();

            // Verify takes no lock: it still answers while another migrator holds it.
            await RunAsync(cs, GovernanceMigrationMode.Verify).WaitAsync(TimeSpan.FromSeconds(30));
        }

        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before);

        // The lock died with the holder: the very next run applies.
        await RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep()]);
        (await CountAsync(cs, ProbeColumnCountSql)).ShouldBe(1);
    });

    [Fact]
    public Task I388_T_02_Run_AppliedStepChecksumMismatch_FailsClosed_AppliesNothing() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);
        await RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep()]);
        var before = await QueryAsync(cs, FingerprintSql);
        var trace = new List<string>();

        var edited = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep(seed: "edited")], trace: trace));
        edited.Code.ShouldBe(GovernanceMigrationCodes.ChecksumMismatch);

        // A tampered base row with later steps applied no longer is exactly the base: the legacy detection rejects it before any history check.
        var tampered = await TamperBaseChecksumAsync(cs, () => RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep()], trace: trace));
        tampered.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);

        trace.ShouldBeEmpty();
        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before);
    });

    [Fact]
    public Task I388_T_02_Run_HistoryGapOrRenamedStep_FailsClosedWithOwnCodes() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaseOnlyHistoryAsync(db);
        var trace = new List<string>();

        await ExecAsync(cs, "UPDATE autheris_schema_migrations SET name = 'renamed' WHERE version = 1");
        var renamed = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply, trace: trace));
        renamed.Code.ShouldBe(GovernanceMigrationCodes.HistoryRenamed);
        await ExecAsync(cs, "UPDATE autheris_schema_migrations SET name = '" + GovernanceBaseStep.Name + "' WHERE version = 1");

        await ExecAsync(cs, "INSERT INTO autheris_schema_migrations (version, name, checksum, applied_at, applied_by) VALUES (" + (ProbeVersion + 1) + ", 'x', 'y', 'z', 'w')");   // skips the probe version: a real gap
        var gap = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep()], allowNewer: true, trace: trace));
        gap.Code.ShouldBe(GovernanceMigrationCodes.HistoryGap);

        trace.ShouldBeEmpty();
        (await CountAsync(cs, ProbeColumnCountSql)).ShouldBe(0);
    });

    [Fact]
    public Task I388_T_03_Run_NewerThanBuild_FailsClosed_AndAllowNewerStillChecksKnownPrefixWithoutDdl() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);
        var step = ProbeStep();
        await RunAsync(cs, GovernanceMigrationMode.Apply, [step]);
        var trace = new List<string>();

        // An older build (catalogue without step 2) against the newer database.
        var newer = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply, trace: trace));
        newer.Code.ShouldBe(GovernanceMigrationCodes.NewerThanBuild);

        var log = new List<string>();
        await RunAsync(cs, GovernanceMigrationMode.Apply, allowNewer: true, trace: trace, log: log);
        trace.ShouldBeEmpty("AllowNewerSchema never executes DDL");
        log.ShouldContain(m => m.Contains(GovernanceMigrationCodes.NewerAllowedWarning, StringComparison.Ordinal));

        var tampered = await TamperBaseChecksumAsync(cs, () => RunAsync(cs, GovernanceMigrationMode.Apply, allowNewer: true, trace: trace));
        tampered.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        trace.ShouldBeEmpty();
    });

    [Fact]
    public Task I388_T_08_Verify_WithPendingStep_FailsWithPendingCode_AndWritesNothing() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);
        var before = await QueryAsync(cs, FingerprintSql);

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Verify, [ProbeStep()]));

        ex.Code.ShouldBe(GovernanceMigrationCodes.Pending);
        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(ProbeVersion - 1);
    });

    [Fact]
    public Task I388_T_06_Run_DriftInsideStep_AbortsAndRollsBackStepAndRecordsNoVersion() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);
        var before = await QueryAsync(cs, FingerprintSql);

        // The delta promises a NOT NULL column, the SQL adds a nullable one: the per-step shape check fails inside the transaction.
        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep(wrongNullability: true)]));

        ex.Code.ShouldBe(GovernanceMigrationCodes.Drift);
        ex.Deviations.ShouldContain(d => d.Kind == SchemaDeviationKind.WrongNullability && d.Name == ProbeColumn);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations WHERE version = " + ProbeVersion)).ShouldBe(0);
        (await CountAsync(cs, ProbeColumnCountSql)).ShouldBe(0, "the transactional DDL of the step was rolled back");
        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before);

        // Fixing the delta lets the very same database upgrade: nothing was left half-applied.
        await RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep()]);
        (await CountAsync(cs, ProbeColumnCountSql)).ShouldBe(1);
    });

    [Fact]
    public Task I388_T_11_Verify_RuntimeLoginWithWriteOnHistory_Warns_AndFailsWithRequireLeastPrivilege() => WithDbAsync(async db =>
    {
        await MigrateBaselineAsync(db);
        var (privileged, cleanupPrivileged) = await CreateReadOnlyLoginAsync(db, writeOnHistory: true);
        var (clean, cleanupClean) = await CreateReadOnlyLoginAsync(db, writeOnHistory: false);
        try
        {
            var warned = new List<string>();
            await RunAsync(privileged, GovernanceMigrationMode.Verify, log: warned);
            warned.ShouldContain(m => m.Contains(GovernanceMigrationCodes.RuntimeLoginPrivileged, StringComparison.Ordinal));

            var strict = await Should.ThrowAsync<GovernanceSchemaDriftException>(
                () => RunAsync(privileged, GovernanceMigrationMode.Verify, requireLeastPrivilege: true));
            strict.Code.ShouldBe(GovernanceMigrationCodes.RuntimeLoginPrivileged);

            // A login without write access on the history is neither warned about nor rejected, even in strict mode.
            var quiet = new List<string>();
            await RunAsync(clean, GovernanceMigrationMode.Verify, requireLeastPrivilege: true, log: quiet);
            quiet.ShouldNotContain(m => m.Contains(GovernanceMigrationCodes.RuntimeLoginPrivileged, StringComparison.Ordinal));
        }
        finally
        {
            await cleanupPrivileged();
            await cleanupClean();
        }
    });

    // ---- Governance re-baseline (issue #1585): databases created by the retired base are rejected before any DDL ----

    private const string ForgedLegacyStepRowSql =
        "INSERT INTO autheris_schema_migrations (version, name, checksum, applied_at, applied_by) VALUES (2, 'key_and_index_column_direction', 'forged', 'z', 'w')";

    private static void ShouldBeUnsupportedBase(GovernanceSchemaDriftException ex)
    {
        ex.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        ex.InnerException.ShouldBeNull("the message must not leak provider details");
    }

    private Task BuildLegacyAsync(string cs, int upTo = LegacyGovernanceSchemaBuilder.LastLegacyVersion, bool writeHistory = true) =>
        LegacyGovernanceSchemaBuilder.BuildAsync(Engine, cs, upTo, writeHistory);

    [Theory]
    [InlineData(GovernanceMigrationMode.Apply)]
    [InlineData(GovernanceMigrationMode.Verify)]
    public Task Rebaseline_LegacyDatabaseAt0060_FailsUnsupportedBase_ExecutesNoDdl(GovernanceMigrationMode mode) => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await BuildLegacyAsync(cs);
        var before = await GovernanceCatalogDump.DumpAsync(Engine, cs);
        var historyBefore = await QueryAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations");
        var trace = new List<string>();

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, mode, [ProbeStep()], trace: trace));

        ShouldBeUnsupportedBase(ex);
        ex.Message.ShouldContain("0060");
        trace.ShouldBeEmpty("no DDL and no step may run on a legacy database");
        GovernanceCatalogDump.AssertEqual(before, await GovernanceCatalogDump.DumpAsync(Engine, cs), "before", "after");
        (await QueryAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(historyBefore);
        (await CountAsync(cs, ProbeColumnCountSql)).ShouldBe(0);
    });

    [Fact]
    public Task Rebaseline_LegacyDatabaseAt0060_WithAllowNewerSchema_StillFailsUnsupportedBase() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await BuildLegacyAsync(cs);
        var trace = new List<string>();

        var apply = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply, allowNewer: true, trace: trace));
        var verify = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Verify, allowNewer: true, trace: trace));

        ShouldBeUnsupportedBase(apply);
        ShouldBeUnsupportedBase(verify);
        trace.ShouldBeEmpty("AllowNewerSchema never accepts or touches a legacy database");
    });

    [Fact]
    public Task Rebaseline_LegacyBaseOnly_FailsUnsupportedBase() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await BuildLegacyAsync(cs, upTo: 1);
        var before = await GovernanceCatalogDump.DumpAsync(Engine, cs);
        var trace = new List<string>();

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply, trace: trace));

        ShouldBeUnsupportedBase(ex);
        trace.ShouldBeEmpty();
        GovernanceCatalogDump.AssertEqual(before, await GovernanceCatalogDump.DumpAsync(Engine, cs), "before", "after");
    });

    [Fact]
    public Task Rebaseline_LegacyTablesWithoutHistory_FailsUnsupportedBase() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await BuildLegacyAsync(cs, writeHistory: false);
        var trace = new List<string>();

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply, trace: trace));

        ShouldBeUnsupportedBase(ex);
        trace.ShouldBeEmpty();
        (await CountAsync(cs, HistoryTableCountSql)).ShouldBe(0, "not even the history table is created for a legacy database");
    });

    [Fact]
    public Task Rebaseline_HybridNewRow1WithLegacyRows_FailsUnsupportedBase() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaseOnlyHistoryAsync(db); // a genuine new base row 1 ...
        await ExecAsync(cs, ForgedLegacyStepRowSql); // ... forged together with a retired step row
        var trace = new List<string>();

        var apply = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply, trace: trace));
        var verify = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Verify, trace: trace));

        ShouldBeUnsupportedBase(apply);
        ShouldBeUnsupportedBase(verify);
        trace.ShouldBeEmpty();
    });

    [Fact]
    public Task Rebaseline_ConcurrentRunnersOnLegacyDb_BothFailAndNothingChanges() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await BuildLegacyAsync(cs);
        var before = await GovernanceCatalogDump.DumpAsync(Engine, cs);
        var trace = new List<string>();
        var start = new TaskCompletionSource();

        var runs = Enumerable.Range(0, 2).Select(_ => Task.Run(async () =>
        {
            await start.Task;
            return await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply, trace: trace));
        })).ToArray();
        start.SetResult();
        var failures = await Task.WhenAll(runs);

        failures.ShouldAllBe(f => f.Code == GovernanceMigrationCodes.UnsupportedBase);
        trace.ShouldBeEmpty();
        GovernanceCatalogDump.AssertEqual(before, await GovernanceCatalogDump.DumpAsync(Engine, cs), "before", "after");
    });

    [Fact]
    public Task Rebaseline_FailedBaseBatch_LeavesNoTablesAndNoHistoryRow() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await ExecAsync(cs, ConflictingObjectSql); // not a table, so the adoption check accepts the database and the base starts

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply));

        ex.Code.ShouldBe(GovernanceMigrationCodes.StepFailed);
        (await CountAsync(cs, NonHistoryTableCountSql)).ShouldBe(0, "the base is one transaction: no partial base remains");
        if (await CountAsync(cs, HistoryTableCountSql) > 0)
        {
            (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(0, "no history row for a failed base");
        }

        // Nothing was left half-applied: once the obstacle is gone the very same database takes the base.
        await ExecAsync(cs, DropConflictingObjectSql);
        await RunAsync(cs, GovernanceMigrationMode.Apply);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(ProbeVersion - 1, "the base row plus every forward step of the shipped catalogue");
        (await CountAsync(cs, NonHistoryTableCountSql)).ShouldBeGreaterThan(0);
    });

    /// <summary>
    /// Issue #1851: the shipped catalogue ends with a single governance domain. No governance table keeps a tenant column, and the one
    /// <c>governance_domain</c> row of a fresh database names the default domain.
    /// </summary>
    [Fact]
    public Task NewDatabase_HasNoTenantColumns_AndOneDefaultGovernanceDomain() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);

        (await CountAsync(cs, TenantColumnCountSql)).ShouldBe(0);
        (await CountAsync(cs, "SELECT COUNT(*) FROM governance_domain")).ShouldBe(1);
        (await QueryAsync(cs, "SELECT legacy_tenant_id FROM governance_domain WHERE id = 1")).ShouldBe("default");
    });

    /// <summary>
    /// Issue #1791: a <c>governance_base_v3</c> database created by a build without step <c>0002_persisted_vocabulary</c> stores C# member
    /// names and the old defaults. The step rewrites them to the UPPER_SNAKE vocabulary in place, moves the defaults and adds the CHECK
    /// constraints, which then refuse a value outside the vocabulary.
    /// </summary>
    [Fact]
    public Task Step0002_UpgradesABaseV3Database_RewritesMemberNames_AndTheChecksHold() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await RunAsync(cs, GovernanceMigrationMode.Apply, stepCap: 1);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(1, "the database holds the base only, as an earlier build created it");

        const string From = "'2026-01-01T00:00:00+00:00'";
        const string To = "'2099-01-01T00:00:00+00:00'";
        await ExecAsync(cs, "INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active) VALUES ('t1791', 'Database', 'src', 'sch', 'tbl', 'tbl', 1)");
        await ExecAsync(cs, "INSERT INTO CONSENTS (id, effect, grantee_type, grantee_sid, valid_from, valid_to, is_revoked, tenant_id, object_pattern, data_source) " +
            $"VALUES ('c1791', 'Allow', 'ServicePrincipal', 'sp-1', {From}, {To}, 0, 'tenant-a', 'sch.*', 'src')");
        await ExecAsync(cs, "INSERT INTO CONSENT_REQUESTS (id, table_id, requester_sid, requested_grantee_type, requested_grantee_ref, business_justification, status, requested_at, requested_valid_to, tenant_id, requested_valid_from, updated_at) " +
            $"VALUES ('r1791', 't1791', 'u-1', 'User', 'u-1', 'why', 'PENDING', {From}, {To}, 'tenant-a', {From}, {From})");
        await ExecAsync(cs, "INSERT INTO VIRTUAL_FILTERS (id, tenant_id, name, source, definition_json, definition_hash, updated_at, evaluation_mode) " +
            $"VALUES ('v1791', 'tenant-a', 'f', 'api', '{{}}', 'h', {From}, 'KeySet')");
        await ExecAsync(cs, "INSERT INTO governance_manifest_proposals (id, tenant_id, scope_name, submitted_by, submitted_at, manifest_json, diff_json, state_hash, status, expires_at) " +
            $"VALUES ('p1791', 'tenant-a', 's', 'u-1', {From}, '{{}}', '{{}}', 'h', 'Pending', {To})");
        await ExecAsync(cs, "INSERT INTO table_write_policies (tenant_id, table_id, mode, allowed_operations_json, require_pk_predicate, require_row_filter, updated_by, updated_at) " +
            $"VALUES ('tenant-a', 't1791', 'BoundedSingleTable', '[\"Insert\",\"Update\"]', {TrueLiteral}, {TrueLiteral}, 'u-1', {From})");

        await RunAsync(cs, GovernanceMigrationMode.Apply);

        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations WHERE version = 2 AND name = 'persisted_vocabulary'")).ShouldBe(1);
        (await QueryAsync(cs, "SELECT effect FROM CONSENTS WHERE id = 'c1791'")).ShouldBe("ALLOW");
        (await QueryAsync(cs, "SELECT grantee_type FROM CONSENTS WHERE id = 'c1791'")).ShouldBe("SERVICE_PRINCIPAL");
        (await QueryAsync(cs, "SELECT requested_grantee_type FROM CONSENT_REQUESTS WHERE id = 'r1791'")).ShouldBe("USER");
        (await QueryAsync(cs, "SELECT request_kind FROM CONSENT_REQUESTS WHERE id = 'r1791'")).ShouldBe("DATA", "the old default CONSENT is the data request kind");
        (await QueryAsync(cs, "SELECT status FROM CONSENT_REQUESTS WHERE id = 'r1791'")).ShouldBe("PENDING");
        (await QueryAsync(cs, "SELECT evaluation_mode FROM VIRTUAL_FILTERS WHERE id = 'v1791'")).ShouldBe("KEY_SET");
        (await QueryAsync(cs, "SELECT status FROM VIRTUAL_FILTERS WHERE id = 'v1791'")).ShouldBe("ACTIVE", "the old default Active");
        (await QueryAsync(cs, "SELECT status FROM governance_manifest_proposals WHERE id = 'p1791'")).ShouldBe("PENDING");
        (await QueryAsync(cs, "SELECT mode FROM table_write_policies WHERE table_id = 't1791'")).ShouldBe("BOUNDED_SINGLE_TABLE");
        (await QueryAsync(cs, "SELECT allowed_operations_json FROM table_write_policies WHERE table_id = 't1791'")).ShouldBe("[\"INSERT\",\"UPDATE\"]");

        // Step 0004 converted the single tenant of the database into the governance domain and dropped the tenant columns.
        (await QueryAsync(cs, "SELECT legacy_tenant_id FROM governance_domain WHERE id = 1")).ShouldBe("tenant-a");
        (await CountAsync(cs, TenantColumnCountSql)).ShouldBe(0);

        // The defaults use the new spelling.
        await ExecAsync(cs, "INSERT INTO VIRTUAL_FILTERS (id, name, source, definition_json, definition_hash, updated_at) " +
            $"VALUES ('v1791b', 'g', 'api', '{{}}', 'h', {From})");
        (await QueryAsync(cs, "SELECT evaluation_mode FROM VIRTUAL_FILTERS WHERE id = 'v1791b'")).ShouldBe("LIVE");
        (await QueryAsync(cs, "SELECT status FROM VIRTUAL_FILTERS WHERE id = 'v1791b'")).ShouldBe("ACTIVE");

        // The CHECK constraints refuse a member name that is not a spelling variant of the vocabulary, and an unknown value.
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, "UPDATE CONSENTS SET grantee_type = 'ServicePrincipal' WHERE id = 'c1791'"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, "UPDATE CONSENTS SET effect = 'Permit' WHERE id = 'c1791'"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, "UPDATE VIRTUAL_FILTERS SET evaluation_mode = 'KeySet' WHERE id = 'v1791'"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, "UPDATE table_write_policies SET mode = '2' WHERE table_id = 't1791'"));

        // A second Apply and a Verify run are no-ops.
        await RunAsync(cs, GovernanceMigrationMode.Apply);
        await RunAsync(cs, GovernanceMigrationMode.Verify);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(ProbeVersion - 1);
    });

    /// <summary>Issue #1791: a stored value that is no spelling of its vocabulary makes step 0002 fail and roll back; nothing is rewritten.</summary>
    [Fact]
    public Task Step0002_UnknownStoredValue_FailsTheStep_AndRollsBack() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await RunAsync(cs, GovernanceMigrationMode.Apply, stepCap: 1);
        const string From = "'2026-01-01T00:00:00+00:00'";
        await ExecAsync(cs, "INSERT INTO CONSENTS (id, effect, grantee_type, grantee_sid, valid_from, valid_to, is_revoked, tenant_id, object_pattern, data_source) " +
            $"VALUES ('c1791a', 'Allow', 'User', 'u-1', {From}, {From}, 0, 'tenant-a', 'sch.*', 'src')");
        await ExecAsync(cs, "INSERT INTO CONSENTS (id, effect, grantee_type, grantee_sid, valid_from, valid_to, is_revoked, tenant_id, object_pattern, data_source) " +
            $"VALUES ('c1791b', 'Permit', 'User', 'u-1', {From}, {From}, 0, 'tenant-a', 'sch.*', 'src')");

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply));

        ex.Code.ShouldBe(GovernanceMigrationCodes.StepFailed);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(1, "no history row for the failed step");
        (await QueryAsync(cs, "SELECT effect FROM CONSENTS WHERE id = 'c1791a'")).ShouldBe("Allow", "the step is one transaction");
    });

    /// <summary>
    /// Issues #1814 (DB-22) and #1818 (GOV2-4): a database at step 0002 holds OpenMetadata sync consents that share the marker request id.
    /// Step 0003 moves them to the grant source OPENMETADATA_SYNC without a request id, replaces the marker-filtered unique indexes by
    /// request-id-only ones, and makes the assignment decision history survive a profile deletion and reject UPDATE and DELETE.
    /// </summary>
    [Fact]
    public Task Step0003_UpgradesAStep0002Database_MovesMarkerConsents_AndKeepsDecisionHistory() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await RunAsync(cs, GovernanceMigrationMode.Apply, stepCap: 2);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(2, "the database is at step 0002, as the previous build left it");

        const string Marker = "0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19";
        const string Request = "11111111-1111-1111-1111-111111111111";
        const string From = "'2026-01-01T00:00:00+00:00'";
        const string To = "'2099-01-01T00:00:00+00:00'";
        // Rows written before the upgrade carry the tenant column of the step 0002 schema; step 0004 removes it.
        static string Consent(string id, string? requestId, bool legacy = false) =>
            $"INSERT INTO CONSENTS (id, consent_request_id, effect, grantee_type, grantee_sid, valid_from, valid_to, is_revoked, {(legacy ? "tenant_id, " : string.Empty)}object_pattern, data_source) " +
            $"VALUES ('{id}', {(requestId is null ? "NULL" : $"'{requestId}'")}, 'ALLOW', 'USER', 'u-{id}', {From}, {To}, 0, {(legacy ? "'tenant-a', " : string.Empty)}'sch.*', 'src')";
        // Two sync consents share the marker (the old indexes exclude it), one consent belongs to a real request.
        await ExecAsync(cs, Consent("c1814a", Marker, legacy: true));
        await ExecAsync(cs, Consent("c1814b", Marker, legacy: true));
        await ExecAsync(cs, Consent("c1814r", Request, legacy: true));
        await ExecAsync(cs, "INSERT INTO ACCESS_PROFILES (profile_id, tenant_id, name, created_by) VALUES ('p1818', 'tenant-a', 'profile', 'admin')");
        await ExecAsync(cs, "INSERT INTO ACCESS_PROFILE_ASSIGNMENT_DECISIONS (decision_id, tenant_id, assignment_id, profile_id, subject_type, subject_norm, decision, decided_by, decided_at) " +
            $"VALUES ('22222222-2222-2222-2222-222222222222', 'tenant-a', '33333333-3333-3333-3333-333333333333', 'p1818', 'USER', 'U-1', 'APPROVED', 'admin', {From})");

        await RunAsync(cs, GovernanceMigrationMode.Apply);

        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations WHERE version = 3 AND name = 'decision_history_and_sync_grant_source'")).ShouldBe(1);
        (await CountAsync(cs, "SELECT COUNT(*) FROM CONSENTS WHERE id IN ('c1814a', 'c1814b') AND grant_source = 'OPENMETADATA_SYNC' AND consent_request_id IS NULL")).ShouldBe(2);
        (await CountAsync(cs, $"SELECT COUNT(*) FROM CONSENTS WHERE consent_request_id = '{Marker}'")).ShouldBe(0, "no row keeps the marker");
        (await QueryAsync(cs, "SELECT grant_source FROM CONSENTS WHERE id = 'c1814r'")).ShouldBe("CONSENT_REQUEST");
        (await QueryAsync(cs, "SELECT consent_request_id FROM CONSENTS WHERE id = 'c1814r'")).ShouldBe(Request);

        // The new unique index needs no marker exclusion: a second activation of the same request generation is refused, sync consents
        // (no request id) are not constrained, and the grant source vocabulary is exact.
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, Consent("c1814dup", Request)));
        await ExecAsync(cs, Consent("c1814c", null).Replace("'ALLOW'", "'DENY'", StringComparison.Ordinal));
        await ExecAsync(cs, "UPDATE CONSENTS SET grant_source = 'OPENMETADATA_SYNC' WHERE id = 'c1814c'");
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, "UPDATE CONSENTS SET grant_source = 'OpenMetadataSync' WHERE id = 'c1814c'"));

        // The decision history survives the deletion of its profile and is append-only.
        await ExecAsync(cs, "DELETE FROM ACCESS_PROFILES WHERE profile_id = 'p1818'");
        (await CountAsync(cs, "SELECT COUNT(*) FROM ACCESS_PROFILE_ASSIGNMENT_DECISIONS WHERE profile_id = 'p1818'")).ShouldBe(1);
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, "UPDATE ACCESS_PROFILE_ASSIGNMENT_DECISIONS SET decision = 'REJECTED' WHERE profile_id = 'p1818'"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(cs, "DELETE FROM ACCESS_PROFILE_ASSIGNMENT_DECISIONS WHERE profile_id = 'p1818'"));
        (await QueryAsync(cs, "SELECT decision FROM ACCESS_PROFILE_ASSIGNMENT_DECISIONS WHERE profile_id = 'p1818'")).ShouldBe("APPROVED");

        // A second Apply and a Verify run are no-ops.
        await RunAsync(cs, GovernanceMigrationMode.Apply);
        await RunAsync(cs, GovernanceMigrationMode.Verify);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(ProbeVersion - 1);
    });

    /// <summary>
    /// Issue #1851: step 0004 converts a step 0003 database of one tenant into the single governance domain. It refuses (nothing executed,
    /// no history row) while the data holds a second tenant or while a key rebuilt without the tenant column would collide with a row of
    /// the reserved platform bucket; once the data fits one domain the very same database upgrades.
    /// </summary>
    [Fact]
    public Task Step0004_MultiTenantOrCollidingData_FailsClosed_ThenUpgradesTheSingleTenant() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await RunAsync(cs, GovernanceMigrationMode.Apply, stepCap: 3);
        await ExecAsync(cs, "INSERT INTO ACCESS_PROFILES (profile_id, tenant_id, name, created_by) VALUES ('p1851a', 'tenant-a', 'a', 'admin')");
        await ExecAsync(cs, "INSERT INTO ACCESS_PROFILES (profile_id, tenant_id, name, created_by) VALUES ('p1851b', 'tenant-b', 'b', 'admin')");
        var before = await QueryAsync(cs, FingerprintSql);

        var twoTenants = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply));

        twoTenants.Code.ShouldBe(TenantRemovalPrecondition.ErrorCode);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(3, "no history row for the refused step");
        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before, "nothing was executed");

        await ExecAsync(cs, "DELETE FROM ACCESS_PROFILES WHERE profile_id = 'p1851b'");
        await ExecAsync(cs, "INSERT INTO ACCESS_PROFILES (profile_id, tenant_id, name, created_by) VALUES ('p1851a', '_platform', 'platform', 'admin')");

        var collision = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply));

        collision.Code.ShouldBe(TenantRemovalPrecondition.ErrorCode);
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(3);

        await ExecAsync(cs, "DELETE FROM ACCESS_PROFILES WHERE tenant_id = '_platform'");
        await RunAsync(cs, GovernanceMigrationMode.Apply);

        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(ProbeVersion - 1);
        (await QueryAsync(cs, "SELECT legacy_tenant_id FROM governance_domain WHERE id = 1")).ShouldBe("tenant-a");
        (await QueryAsync(cs, "SELECT name FROM ACCESS_PROFILES WHERE profile_id = 'p1851a'")).ShouldBe("a");
        (await CountAsync(cs, TenantColumnCountSql)).ShouldBe(0);
    });

    /// <summary>
    /// Issue #1851: step 0004 drops the tenant column the stored audit hashes were computed over, so it verifies the legacy audit chain
    /// first. A chain that does not verify refuses the step with <c>AUDIT_LEGACY_CHAIN_INVALID</c> before any statement.
    /// </summary>
    [Fact]
    public Task Step0004_ForgedLegacyAuditRow_FailsClosedWithLegacyChainInvalid() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await RunAsync(cs, GovernanceMigrationMode.Apply, stepCap: 3);
        await ExecAsync(cs, "INSERT INTO AUDIT_LOG_ENTRIES (id, occurred_at, event_type, actor_sid, target_table, target_column, decision, trace_id, details_json, prev_hash, entry_hash, tenant_id, seq) " +
            "VALUES ('a1851', '2026-01-01T00:00:00.0000000+00:00', 'FORGED', 'S-1-1851', 'dbo.t', NULL, 'ALLOW', 'trace-1851', '{}', 'forged-prev', 'forged-hash', 'tenant-a', 1)");
        var before = await QueryAsync(cs, FingerprintSql);

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => RunAsync(cs, GovernanceMigrationMode.Apply));

        ex.Code.ShouldBe(LegacyChainPrecondition.ErrorCode);
        ex.Message.ShouldNotContain("forged-hash");
        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations")).ShouldBe(3, "no history row for the refused step");
        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before, "nothing was executed");
    });

    /// <summary>
    /// A history table of an earlier build has no compatibility column. The run that records the next step adds it first; a run without a
    /// pending step changes nothing, because its login may not hold DDL rights.
    /// </summary>
    [Fact]
    public Task HistoryOfAnEarlierBuild_GetsTheCompatibilityColumnWithTheNextStep() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        await MigrateBaselineAsync(db);
        (await CountAsync(cs, "SELECT min_compatible_version FROM autheris_schema_migrations WHERE version = 9")).ShouldBe(9);
        await ExecAsync(cs, "ALTER TABLE autheris_schema_migrations DROP COLUMN min_compatible_version");
        var before = await QueryAsync(cs, FingerprintSql);
        var trace = new List<string>();

        await RunAsync(cs, GovernanceMigrationMode.Apply, trace: trace);
        await RunAsync(cs, GovernanceMigrationMode.Verify);

        trace.ShouldBeEmpty();
        (await QueryAsync(cs, FingerprintSql)).ShouldBe(before);
        (await ReadPurgeStore(cs).GetRequiredSchemaVersionAsync(ProbeVersion - 1)).ShouldBe(int.MaxValue, "without the column no older build is compatible");

        await RunAsync(cs, GovernanceMigrationMode.Apply, [ProbeStep() with { MinCompatibleVersion = ProbeVersion - 1 }]);

        (await CountAsync(cs, "SELECT COUNT(*) FROM autheris_schema_migrations WHERE min_compatible_version IS NULL")).ShouldBe(ProbeVersion - 1);
        (await ReadPurgeStore(cs).GetRequiredSchemaVersionAsync(ProbeVersion - 1)).ShouldBe(ProbeVersion - 1);
        (await ReadPurgeStore(cs).GetRequiredSchemaVersionAsync(ProbeVersion - 2)).ShouldBe(ProbeVersion - 1, "a step without a value requires itself");
    });

    private MigrationPurgeStore ReadPurgeStore(string connectionString) =>
        new(Engine == "postgresql"
            ? new Autheris.Infrastructure.Persistence.Dialects.PostgreSqlGovernanceDialect(connectionString)
            : new Autheris.Infrastructure.Persistence.Dialects.SqlServerGovernanceDialect(connectionString));
}
