namespace Autheris.Tests.Unit.Catalog;

using Autheris.Domain.Security;
using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Governance.Grants;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed partial class HttpApiSyncGovernanceTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_FailureThatLeavesATableBehind_IsReportedAsPartialAndTheTableIsInactive()
    {
        var h = Create();
        var plan = await h.Service.PlanAsync(Request(GovernedTable));
        h.Consent.FailOnApply = new GrantPolicyViolationException(GrantDecision.Deny(GrantErrorCodes.FourEyesRequired, "refused"));
        h.Tables.RefuseDeletes = true;

        var partial = await Should.ThrowAsync<HttpApiSyncPartialApplyException>(() => h.Service.ApplyAsync(Request(GovernedTable, planHash: plan.PlanHash)));

        partial.Compensation.FailedCount.ShouldBe(1);
        partial.Compensation.CommittedItems.Single().Name.ShouldBe("customer");
        h.Tables.Items[CustomerId].Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_FailureWhenTheStoredTableCannotBeRead_CountsItAsNotRolledBack()
    {
        var h = Create();
        var plan = await h.Service.PlanAsync(Request(GovernedTable));
        h.Consent.FailOnApply = new GrantPolicyViolationException(GrantDecision.Deny(GrantErrorCodes.FourEyesRequired, "refused"));
        h.Tables.FailReadsAfterUpsert = true;

        var partial = await Should.ThrowAsync<HttpApiSyncPartialApplyException>(() => h.Service.ApplyAsync(Request(GovernedTable, planHash: plan.PlanHash)));

        partial.Compensation.FailedCount.ShouldBe(1);
    }

    [Fact]
    public async Task Plan_ReportsAClassHeldBackByPrecedenceAsKept()
    {
        var h = Create();
        var first = await h.Service.PlanAsync(Request("tables:\n  customer:\n    classification: confidential\n"));
        await h.Service.ApplyAsync(Request("tables:\n  customer:\n    classification: confidential\n", planHash: first.PlanHash));
        h.Writer.SkipTableClass = true;

        var plan = await h.Service.PlanAsync(Request("tables:\n  customer:\n    classification: secret\n"));

        plan.Governance.ShouldNotBeNull().ShouldContain(g => g.Kind == "classification" && g.Action == "unchanged");
        plan.Warnings.ShouldContain(w => w.Contains("kept", System.StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_FailureAfterTheConsentWasWritten_RevokesTheConsentAndReturnsTheTableToTheUnassignedContainer()
    {
        var h = Create();
        var plan = await h.Service.PlanAsync(Request(GovernedTable));
        h.Audit.FailGovernanceApplied = true;

        await Should.ThrowAsync<InvalidOperationException>(() => h.Service.ApplyAsync(Request(GovernedTable, planHash: plan.PlanHash)));

        h.Consent.Created.ShouldNotBeEmpty();
        h.Consent.Revoked.ShouldBe(h.Consent.Created);
        h.Owners.Assigned.ShouldContain((Guid.Empty, CustomerId.ToString()));
        h.Tables.Items.ContainsKey(CustomerId).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Plan_AllowConsentOnTableCreatedInAContainerWithSecretDefault_IsRejectedBeforeAnyWrite()
    {
        var h = Create(containerClass: ProtectionClass.Secret);

        var rejected = await Rejected(() => h.Service.PlanAsync(Request("""
            tables:
              customer:
                owner: S-1-5-21-1000-CRM-OWNERS
                consent:
                  - granteeType: group
                    granteeRef: S-1-5-21-1000-ANALYSTS
                    effect: Allow
                    validUntil: 2027-06-30T00:00:00Z
                    description: Monthly churn analysis by the CRM analytics team
            """)));

        rejected.Reason.ShouldBe(HttpApiSyncReasons.ConsentRejected);
        h.Tables.Items.ShouldBeEmpty();
        h.Consent.Applied.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Plan_TableKeyWithoutMatchingTable_RejectsDeclaredGovernance()
    {
        var h = Create();

        var rejected = await Rejected(() => h.Service.PlanAsync(Request("""
            tables:
              customers:
                classification: secret
                columns:
                  email: { pii: true }
            """)));

        rejected.Reason.ShouldBe(HttpApiSyncReasons.FieldInvalid);
        h.Tables.Items.ShouldBeEmpty();
        (await Rejected(() => h.Service.ApplyAsync(Request("tables:\n  customers:\n    description: Misspelled\n")))).Reason.ShouldBe(HttpApiSyncReasons.FieldInvalid);
    }

    [Fact]
    public async Task Plan_TableKeyWithoutMatchingTable_KeepsTheWarningWhenNothingIsDeclaredForIt()
    {
        var h = Create();

        var plan = await h.Service.PlanAsync(Request("""
            tables:
              customers:
                jsonRootPath: data
            """));

        plan.Warnings.ShouldContain(w => w.Contains("tables.customers", System.StringComparison.Ordinal));
    }
}
