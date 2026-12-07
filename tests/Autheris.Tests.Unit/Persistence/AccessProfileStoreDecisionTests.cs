using System.Data.Common;
using Autheris.Application.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

/// <summary>Store-level decision transition over a stub connection: the conditional update decides, the invalidation follows an approval only.</summary>
[Trait("Category", "Security")]
public sealed class AccessProfileStoreDecisionTests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly Guid AssignmentId = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private const string Ts = "2026-01-01T00:00:00+00:00";

    private sealed class Harness
    {
        public RecordingGovernanceWriteInvalidator Invalidator { get; } = new();
        public List<IReadOnlyDictionary<string, object?>> Updates { get; } = [];
        public List<IReadOnlyDictionary<string, object?>> PendingReads { get; } = [];
        public int RowsAffected { get; set; } = 1;
        public short Level { get; set; } = 2;
        public string Status { get; set; } = "PENDING";
        public int PendingRowCount { get; set; } = 1;
        public List<string> Events { get; } = [];
        public List<AuditLogEntry> AuditEntries { get; } = [];
        public List<DbTransaction> AuditTransactions { get; } = [];
        public List<DbTransaction> Commits { get; } = [];
        public List<DbTransaction> Rollbacks { get; } = [];
        public int InvalidationsAtCommit { get; private set; } = -1;
        public Exception? AuditFailure { get; set; }
        public Exception? CommitHookFailure { get; set; }
        public int Connections { get; private set; }
        public AccessProfileStore Store { get; }

        public Harness(bool wireAudit = true)
        {
            var conn = new CallbackDbConnection(
                (sql, parameters) =>
                {
                    if (sql.Contains("a.status = 'PENDING'", StringComparison.Ordinal))
                    {
                        PendingReads.Add(parameters);
                        return new StubDbDataReader(Enumerable.Range(0, 16).Select(i => "c" + i).ToList(),
                            Enumerable.Range(0, PendingRowCount).Select(_ => AssignmentRow("PENDING")).ToList());
                    }

                    if (sql.Contains("FROM ACCESS_PROFILE_CLASSIFICATION_ACCESS", StringComparison.Ordinal))
                    {
                        return new StubDbDataReader(["profile_id", "code", "access_level"], [["prof", "PII", Level]]);
                    }

                    if (sql.Contains("FROM ACCESS_PROFILE_ITEMS", StringComparison.Ordinal))
                    {
                        return new StubDbDataReader(["profile_id", "item_no", "object_ref"], [["prof", 1, "sales.orders"]]);
                    }

                    if (sql.Contains("FROM ACCESS_PROFILE_ASSIGNMENTS", StringComparison.Ordinal))
                    {
                        return new StubDbDataReader(Enumerable.Range(0, 16).Select(i => "c" + i).ToList(), [AssignmentRow(Status)]);
                    }

                    return new StubDbDataReader(["profile_id", "tenant_id", "name", "row_scope_json", "justification", "created_by", "created_at", "valid_to"],
                        [["prof", "tenant-a", "n", null, null, null, Ts, null]]);
                },
                executeNonQuery: (sql, parameters) =>
                {
                    if (sql.StartsWith("UPDATE ACCESS_PROFILE_ASSIGNMENTS", StringComparison.Ordinal))
                    {
                        Updates.Add(parameters);
                        Events.Add("update");
                        return RowsAffected;
                    }

                    return 1;
                });
            Store = new AccessProfileStore(
                AccessProfileDialect.PostgreSql,
                (_, _) =>
                {
                    Connections++;
                    return Task.FromResult(new AccessProfileStoreScope(conn, () => ValueTask.CompletedTask));
                },
                writeInvalidator: Invalidator,
                auditInTransaction: wireAudit
                    ? (entry, tx, _) =>
                    {
                        if (AuditFailure is not null)
                        {
                            throw AuditFailure;
                        }

                        Events.Add("audit");
                        AuditEntries.Add(entry);
                        AuditTransactions.Add(tx);
                        return Task.CompletedTask;
                    }
                    : null,
                transactionCommitted: wireAudit
                    ? tx =>
                    {
                        Events.Add("commit");
                        InvalidationsAtCommit = Invalidator.WideCalls.Count;
                        Commits.Add(tx);
                        if (CommitHookFailure is not null)
                        {
                            throw CommitHookFailure;
                        }
                    }
                    : null,
                rollbackTransaction: wireAudit
                    ? (tx, _) =>
                    {
                        Events.Add("rollback");
                        Rollbacks.Add(tx);
                        return Task.CompletedTask;
                    }
                    : null);
        }

        private static object?[] AssignmentRow(string status) =>
            ["prof", "grp", "Group", Ts, null, "adm1", null, null, "mapping", "Standard", 0, AssignmentId, status, null, null, null];
    }

    [Fact]
    public async Task Decide_Approve_InvalidatesCacheOnce_AndBindsTenantAndId()
    {
        var h = new Harness();

        var approved = await h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, ProfileDecisionAudit.Entry(), default);

        approved.Status.ShouldBe(AccessProfileAssignmentStatus.Approved);
        approved.ApprovedBy.ShouldBe("adm2");
        h.Invalidator.WideCalls.Count.ShouldBe(1);
        h.Invalidator.WideCalls[0].InvalidateAccessProfiles.ShouldBeTrue();
        var update = h.Updates.Single();
        update["@tenantId"].ShouldBe("tenant-a");
        update["@profileId"].ShouldBe("prof");
        update["@assignmentId"].ShouldBe(AssignmentId);
        update["@status"].ShouldBe("APPROVED");
    }

    [Fact]
    public async Task Decide_Approve_InvalidationFailureAfterCommit_ThrowsDedicatedExceptionWithTheDecidedRow()
    {
        var h = new Harness();
        h.Invalidator.ThrowOnInvalidate = true;

        var ex = await Should.ThrowAsync<AccessProfileInvalidationFailedException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, ProfileDecisionAudit.Entry(), default));

        ex.Decided.Status.ShouldBe(AccessProfileAssignmentStatus.Approved);
        ex.Decided.ApprovedBy.ShouldBe("adm2");
        h.Updates.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Decide_Reject_DoesNotInvalidateCache_AndStoresReason()
    {
        var h = new Harness();

        var rejected = await h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, false, "adm2", "  no need ", ProfileDecisionAudit.Entry(), default);

        rejected.Status.ShouldBe(AccessProfileAssignmentStatus.Rejected);
        h.Invalidator.WideCalls.ShouldBeEmpty();
        var update = h.Updates.Single();
        update["@status"].ShouldBe("REJECTED");
        update["@reason"].ShouldBe("no need");
        update["@rejectedBy"].ShouldBe("adm2");
    }

    [Fact]
    public async Task Decide_LostRace_ZeroRowsAffected_ThrowsNotPending_WithoutInvalidation()
    {
        var h = new Harness { RowsAffected = 0 };

        var ex = await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, ProfileDecisionAudit.Entry(), default));

        ex.Code.ShouldBe(AccessProfileAssignmentRules.NotPending);
        h.Invalidator.WideCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decide_AlreadyDecidedRow_ThrowsNotPending_BeforeTheUpdate()
    {
        var h = new Harness { Status = "REJECTED" };

        var ex = await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, ProfileDecisionAudit.Entry(), default));

        ex.Code.ShouldBe(AccessProfileAssignmentRules.NotPending);
        h.Updates.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decide_UnknownId_ThrowsKeyNotFound()
    {
        var h = new Harness();

        await Should.ThrowAsync<KeyNotFoundException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", Guid.NewGuid(), true, "adm2", null, ProfileDecisionAudit.Entry(), default));
        h.Updates.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decide_NonUnmaskedProfile_ThrowsNotPending()
    {
        var h = new Harness { Level = 1 };

        var ex = await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, false, "adm2", null, ProfileDecisionAudit.Entry(), default));

        ex.Code.ShouldBe(AccessProfileAssignmentRules.NotPending);
        h.Updates.ShouldBeEmpty();
    }

    [Fact]
    public async Task ListPending_ReadsOneExtraRowForHasMore_AndClampsTake()
    {
        var h = new Harness { PendingRowCount = 3 };

        var page = await h.Store.ListPendingAssignmentsAsync(Tenant, 2, null, default);

        page.Items.Count.ShouldBe(2);
        page.HasMore.ShouldBeTrue();
        h.PendingReads.Single()["@take"].ShouldBe(3);
        h.PendingReads.Single()["@tenantId"].ShouldBe("tenant-a");

        var huge = new Harness { PendingRowCount = 1 };
        await huge.Store.ListPendingAssignmentsAsync(Tenant, 100_000, null, default);
        huge.PendingReads.Single()["@take"].ShouldBe(501);
    }

    [Fact]
    public async Task ListPending_DropsProfilesThatNeedNoApproval()
    {
        var h = new Harness { Level = 1, PendingRowCount = 2 };

        var page = await h.Store.ListPendingAssignmentsAsync(Tenant, 10, null, default);

        page.Items.ShouldBeEmpty();
        page.HasMore.ShouldBeFalse();
    }

    [Fact]
    public async Task Decide_Approve_AuditFailure_RollsBack_ThrowsAuditUnavailable_NoInvalidation()
    {
        var h = new Harness { AuditFailure = new InvalidOperationException("secret-sql-text") };

        var ex = await Should.ThrowAsync<AuditUnavailableException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, ProfileDecisionAudit.Entry(), default));

        ex.Message.ShouldNotContain("secret-sql-text");
        h.Commits.ShouldBeEmpty();
        h.Rollbacks.Count.ShouldBe(1);
        h.Invalidator.WideCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decide_Reject_AuditFailure_RollsBack_ThrowsAuditUnavailable()
    {
        var h = new Harness { AuditFailure = new InvalidOperationException("down") };

        await Should.ThrowAsync<AuditUnavailableException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, false, "adm2", "no", ProfileDecisionAudit.Entry(approve: false), default));

        h.Commits.ShouldBeEmpty();
        h.Rollbacks.Count.ShouldBe(1);
        h.Invalidator.WideCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decide_AuditCancelled_PropagatesUnwrapped_AndRollsBack()
    {
        var h = new Harness { AuditFailure = new OperationCanceledException() };

        await Should.ThrowAsync<OperationCanceledException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, ProfileDecisionAudit.Entry(), default));

        h.Commits.ShouldBeEmpty();
        h.Rollbacks.Count.ShouldBe(1);
        h.Invalidator.WideCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decide_WithoutAuditWriter_FailsClosedBeforeUpdate()
    {
        var h = new Harness(wireAudit: false);

        await Should.ThrowAsync<InvalidOperationException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, ProfileDecisionAudit.Entry(), default));

        h.Connections.ShouldBe(0);
        h.Updates.ShouldBeEmpty();
        h.Invalidator.WideCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decide_NullAudit_ThrowsArgumentNull()
    {
        var h = new Harness();

        await Should.ThrowAsync<ArgumentNullException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, null!, default));
        h.Updates.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decide_AuditFailure_InvokesRollbackHook_NotCommitHook()
    {
        var h = new Harness { AuditFailure = new InvalidOperationException("down") };

        await Should.ThrowAsync<AuditUnavailableException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, ProfileDecisionAudit.Entry(), default));

        h.Events.ShouldBe(["update", "rollback"]);
    }

    [Fact]
    public async Task Decide_Success_InvokesCommitHook_AfterAudit()
    {
        var h = new Harness();
        var entry = ProfileDecisionAudit.Entry();

        await h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, entry, default);

        h.Events.ShouldBe(["update", "audit", "commit"]);
        h.Rollbacks.ShouldBeEmpty();
        h.AuditEntries.Single().ShouldBeSameAs(entry);
        h.AuditTransactions.Single().ShouldBeSameAs(h.Commits.Single());
        h.InvalidationsAtCommit.ShouldBe(0);
        h.Invalidator.WideCalls.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Decide_LostRace_WritesNoAudit()
    {
        var h = new Harness { RowsAffected = 0 };

        await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, true, "adm2", null, ProfileDecisionAudit.Entry(), default));

        h.AuditEntries.ShouldBeEmpty();
        h.Commits.ShouldBeEmpty();
        h.Events.ShouldNotContain("audit");
    }

    [Fact]
    public async Task ListPending_WithAfterKey_BindsCursorAsParameters()
    {
        var h = new Harness { PendingRowCount = 1 };
        var at = new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero);

        await h.Store.ListPendingAssignmentsAsync(Tenant, 10, new PendingAssignmentKey(at, AssignmentId), default);
        await h.Store.ListPendingAssignmentsAsync(Tenant, 10, null, default);

        var keyed = h.PendingReads[0];
        keyed["@afterId"].ShouldBe(AssignmentId);
        keyed.ContainsKey("@afterAt").ShouldBeTrue();
        keyed["@tenantId"].ShouldBe("tenant-a");
        h.PendingReads[1].ContainsKey("@afterAt").ShouldBeFalse();
        h.PendingReads[1].ContainsKey("@afterId").ShouldBeFalse();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Decide_CommitHookFailsAfterCommit_ReportsPostCommitFailure_DecisionStaysAndApproveInvalidates(bool approve)
    {
        var h = new Harness { CommitHookFailure = new AuditUnavailableException("anchor not persisted") };

        var ex = await Should.ThrowAsync<AccessProfileInvalidationFailedException>(() => h.Store.DecideAssignmentAsync(Tenant, "prof", AssignmentId, approve, "adm2", approve ? null : "no", ProfileDecisionAudit.Entry(approve: approve), default));

        ex.Decided.Status.ShouldBe(approve ? AccessProfileAssignmentStatus.Approved : AccessProfileAssignmentStatus.Rejected);
        ex.InnerException.ShouldBeOfType<AuditUnavailableException>();
        h.Events.ShouldBe(["update", "audit", "commit"]);
        h.Rollbacks.ShouldBeEmpty();
        h.Invalidator.WideCalls.Count.ShouldBe(approve ? 1 : 0);
    }
}
