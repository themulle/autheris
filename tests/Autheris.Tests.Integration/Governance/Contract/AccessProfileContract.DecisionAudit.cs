using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Decision audit and keyset paging contract of the pending assignments (same transaction audit, chain bookkeeping, gap-free pages).</summary>
public abstract partial class AccessProfileContract
{
    private async Task<int> DecisionRowsAsync(string type, Guid assignmentId) =>
        (await Store.AuditLogs.GetAuditLogEntriesAsync(limit: 500, tenantId: Store.TenantA))
            .Count(e => e.EventType == type && e.DetailsJson.Contains(assignmentId.ToString(), StringComparison.OrdinalIgnoreCase));

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Decide_Approve_WritesOneConsentApprovedRowInSameTransaction()
    {
        if (!Store.IsAvailable) return;
        var p = await NewProfileAsync(MaskingPolicyMode.Unmasked);
        var pending = await Repo.AssignProfileAsync(Store.TenantA, p.ProfileId, Group(Id("grp"), "admin1"));

        await Repo.DecideAssignmentAsync(Store.TenantA, p.ProfileId, pending.Id, true, "admin2", null,
            ProfileDecisionAudit.Entry(Store.TenantA.Value, true, pending.Id));

        (await DecisionRowsAsync(Autheris.Domain.Audit.AuditEventTypes.ConsentApproved, pending.Id)).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Decide_AuditWriteFails_AssignmentRemainsPending_NoAuditRow()
    {
        if (!Store.IsAvailable) return;
        var p = await NewProfileAsync(MaskingPolicyMode.Unmasked);
        var group = Id("grp");
        var pending = await Repo.AssignProfileAsync(Store.TenantA, p.ProfileId, Group(group, "admin1"));
        // A null target table violates a NOT NULL column on both engines, so the audit insert fails inside the decision transaction.
        var oversize = ProfileDecisionAudit.Entry(Store.TenantA.Value, true, pending.Id, nullTargetTable: true);

        await Should.ThrowAsync<Autheris.Application.Audit.AuditUnavailableException>(() =>
            Repo.DecideAssignmentAsync(Store.TenantA, p.ProfileId, pending.Id, true, "admin2", null, oversize));

        (await Repo.GetProfileAsync(Store.TenantA, p.ProfileId))!.Assignments.Single(a => a.Id == pending.Id).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        Ids(await Repo.GetProfilesForSubjectsAsync(Store.TenantA, [], [group], [])).ShouldNotContain(p.ProfileId);
        (await DecisionRowsAsync(Autheris.Domain.Audit.AuditEventTypes.ConsentApproved, pending.Id)).ShouldBe(0);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Decide_Approve_AuditChainVerifiesAndTailAdvances()
    {
        if (!Store.IsAvailable) return;
        var p = await NewProfileAsync(MaskingPolicyMode.Unmasked);
        var pending = await Repo.AssignProfileAsync(Store.TenantA, p.ProfileId, Group(Id("grp"), "admin1"));

        await Repo.DecideAssignmentAsync(Store.TenantA, p.ProfileId, pending.Id, true, "admin2", null,
            ProfileDecisionAudit.Entry(Store.TenantA.Value, true, pending.Id));
        // A following audit row must chain onto the decision row; a stale chain tail would break verification.
        await Store.AuditLogs.RecordAuditEventAsync(ProfileDecisionAudit.Entry(Store.TenantA.Value, true, Guid.NewGuid(), Autheris.Domain.Audit.AuditEventTypes.ConsentDenied));

        (await Store.Repository.VerifyAuditHashChainAsync()).ShouldBeTrue();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ListPending_AfterKey_ReturnsStrictlyLaterRows_AndNeverOtherTenant()
    {
        if (!Store.IsAvailable) return;
        var p = await NewProfileAsync(MaskingPolicyMode.Unmasked);
        for (var i = 0; i < 5; i++)
        {
            await Repo.AssignProfileAsync(Store.TenantA, p.ProfileId, Group(Id("grp"), "admin1"));
        }

        var foreign = await NewProfileAsync(MaskingPolicyMode.Unmasked, Store.TenantB);
        var foreignPending = await Repo.AssignProfileAsync(Store.TenantB, foreign.ProfileId, Group(Id("grp"), "admin1"));

        var all = (await Repo.ListPendingAssignmentsAsync(Store.TenantA, 500)).Items.Select(i => i.Assignment.Id).ToList();
        var paged = new List<Guid>();
        PendingAssignmentKey? after = null;
        while (true)
        {
            var page = await Repo.ListPendingAssignmentsAsync(Store.TenantA, 2, after);
            paged.AddRange(page.Items.Select(i => i.Assignment.Id));
            if (!page.HasMore || page.Items.Count == 0)
            {
                break;
            }

            var last = page.Items[^1].Assignment;
            after = new PendingAssignmentKey(last.AssignedAt, last.Id);
        }

        paged.ShouldBe(all);
        paged.Distinct().Count().ShouldBe(paged.Count);
        paged.ShouldNotContain(foreignPending.Id);
        (await Repo.ListPendingAssignmentsAsync(Store.TenantA, 500, new PendingAssignmentKey(DateTimeOffset.UtcNow.AddDays(1), Guid.Empty)))
            .Items.ShouldAllBe(i => i.Profile.TenantId == Store.TenantA);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ListPending_KeysetPages_AreDisjointAndOrdered()
    {
        if (!Store.IsAvailable) return;
        var p = await NewProfileAsync(MaskingPolicyMode.Unmasked);
        for (var i = 0; i < 4; i++)
        {
            await Repo.AssignProfileAsync(Store.TenantA, p.ProfileId, Group(Id("grp"), "admin1"));
        }

        var first = await Repo.ListPendingAssignmentsAsync(Store.TenantA, 2);
        var last = first.Items[^1].Assignment;
        var second = await Repo.ListPendingAssignmentsAsync(Store.TenantA, 2, new PendingAssignmentKey(last.AssignedAt, last.Id));

        first.Items.Select(i => i.Assignment.Id).Intersect(second.Items.Select(i => i.Assignment.Id)).ShouldBeEmpty();
        second.Items.ShouldAllBe(i => i.Assignment.AssignedAt <= last.AssignedAt);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Decision_history_survives_re_request_and_id_stays_stable()
    {
        if (!Store.IsAvailable) return;
        var p = await NewProfileAsync(MaskingPolicyMode.Unmasked);
        var group = Id("grp");
        var pending = await Repo.AssignProfileAsync(Store.TenantA, p.ProfileId, Group(group, "admin1"));

        // Re-requesting a live assignment keeps its id, even when the caller passes another one.
        var again = await Repo.AssignProfileAsync(Store.TenantA, p.ProfileId, Group(group, "admin1") with { Id = Guid.NewGuid() });
        again.Id.ShouldBe(pending.Id);
        (await Repo.GetProfileAsync(Store.TenantA, p.ProfileId))!.Assignments.Single().Id.ShouldBe(pending.Id);

        await Repo.DecideAssignmentAsync(Store.TenantA, p.ProfileId, pending.Id, false, "admin2", "not needed",
            ProfileDecisionAudit.Entry(Store.TenantA.Value, false, pending.Id, Autheris.Domain.Audit.AuditEventTypes.ConsentDenied));
        var renewedRequest = await Repo.AssignProfileAsync(Store.TenantA, p.ProfileId, Group(group, "admin1"));

        renewedRequest.Id.ShouldNotBe(pending.Id, "a rejected assignment is history; the new request is a new assignment");
        var decisions = Convert.ToInt64(await Store.ExecuteScalarAsync(
            "SELECT COUNT(*) FROM ACCESS_PROFILE_ASSIGNMENT_DECISIONS WHERE tenant_id = @t AND assignment_id = @a AND decision = 'REJECTED' AND decided_by = 'admin2'",
            ("@t", Store.TenantA.Value), ("@a", pending.Id)));
        decisions.ShouldBe(1);
        var foreign = Convert.ToInt64(await Store.ExecuteScalarAsync(
            "SELECT COUNT(*) FROM ACCESS_PROFILE_ASSIGNMENT_DECISIONS WHERE tenant_id = @t AND assignment_id = @a",
            ("@t", Store.TenantB.Value), ("@a", pending.Id)));
        foreign.ShouldBe(0);
    }

    /// <summary>
    /// Issue #1818 (GOV2-4): the decision history is append-only. Deleting the profile (also the bulk-consent rollback path) keeps its
    /// decisions, and the store refuses an UPDATE or DELETE of a decision row.
    /// </summary>
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Decision_history_survives_profile_deletion_and_rejects_update_and_delete()
    {
        if (!Store.IsAvailable) return;
        var p = await NewProfileAsync(MaskingPolicyMode.Unmasked);
        var pending = await Repo.AssignProfileAsync(Store.TenantA, p.ProfileId, Group(Id("grp"), "admin1"));
        await Repo.DecideAssignmentAsync(Store.TenantA, p.ProfileId, pending.Id, false, "admin2", "not needed",
            ProfileDecisionAudit.Entry(Store.TenantA.Value, false, pending.Id, Autheris.Domain.Audit.AuditEventTypes.ConsentDenied));

        (await Repo.DeleteProfileAsync(Store.TenantA, p.ProfileId, System.Threading.CancellationToken.None)).ShouldBeTrue();

        (await Repo.GetProfileAsync(Store.TenantA, p.ProfileId)).ShouldBeNull();
        Convert.ToInt64(await Store.ExecuteScalarAsync(
            "SELECT COUNT(*) FROM ACCESS_PROFILE_ASSIGNMENT_DECISIONS WHERE tenant_id = @t AND profile_id = @p AND assignment_id = @a AND decision = 'REJECTED'",
            ("@t", Store.TenantA.Value), ("@p", p.ProfileId), ("@a", pending.Id))).ShouldBe(1);
        await Should.ThrowAsync<System.Data.Common.DbException>(() => Store.ExecuteScalarAsync(
            "UPDATE ACCESS_PROFILE_ASSIGNMENT_DECISIONS SET decision = 'APPROVED' WHERE tenant_id = @t AND profile_id = @p",
            ("@t", Store.TenantA.Value), ("@p", p.ProfileId)));
        await Should.ThrowAsync<System.Data.Common.DbException>(() => Store.ExecuteScalarAsync(
            "DELETE FROM ACCESS_PROFILE_ASSIGNMENT_DECISIONS WHERE tenant_id = @t AND profile_id = @p",
            ("@t", Store.TenantA.Value), ("@p", p.ProfileId)));
    }
}
