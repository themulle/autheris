namespace Autheris.Tests.Unit.Catalog;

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
