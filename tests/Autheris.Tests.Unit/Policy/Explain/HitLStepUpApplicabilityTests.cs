namespace Autheris.Tests.Unit.Policy.Explain;

using System.Threading;
using System.Threading.Tasks;
using Shouldly;
using Xunit;

public sealed class HitLStepUpApplicabilityTests
{
    private const string Tenant = "tenant-a";

    [Fact]
    public async Task AppliesAsync_SensitiveTable_RestrictedScopeHeld_ReturnsTrue()
    {
        var fixture = new StepUpFixture();

        var applies = await fixture.Enforcer.AppliesAsync(
            StepUpFixture.Target(StepUpFixture.Sensitive()), StepUpFixture.Principal("Agent.Read"), true, Tenant, CancellationToken.None);

        applies.ShouldBeTrue();
    }

    [Fact]
    public async Task AppliesAsync_SensitiveTable_NoRestrictedScope_ReturnsFalseOverHttpAndTrueOverMcp()
    {
        var fixture = new StepUpFixture();
        var target = StepUpFixture.Target(StepUpFixture.Sensitive());
        var plain = StepUpFixture.Principal("Apps.Read");

        (await fixture.Enforcer.AppliesAsync(target, plain, true, Tenant, CancellationToken.None)).ShouldBeFalse();
        (await fixture.Enforcer.AppliesAsync(target, plain, false, Tenant, CancellationToken.None)).ShouldBeTrue();
    }

    [Fact]
    public async Task AppliesAsync_MissingPrincipal_NeverClears()
    {
        var fixture = new StepUpFixture();

        (await fixture.Enforcer.AppliesAsync(
            StepUpFixture.Target(StepUpFixture.Sensitive()), null, true, Tenant, CancellationToken.None)).ShouldBeTrue();
    }

    [Fact]
    public async Task AppliesAsync_UnclassifiedTable_ReturnsFalse()
    {
        var fixture = new StepUpFixture();

        (await fixture.Enforcer.AppliesAsync(
            StepUpFixture.Target(TraceFixtures.Table("id", "name")), StepUpFixture.Principal("Agent.Read"), true, Tenant, CancellationToken.None))
            .ShouldBeFalse();
    }

    [Fact]
    public async Task AppliesAsync_StepUpDisabled_ReturnsFalse()
    {
        var fixture = new StepUpFixture(enabled: false);

        (await fixture.Enforcer.AppliesAsync(
            StepUpFixture.Target(StepUpFixture.Sensitive()), StepUpFixture.Principal("Agent.Read"), true, Tenant, CancellationToken.None))
            .ShouldBeFalse();
    }

    [Fact]
    public async Task AppliesAsync_DoesNotCreateTicket()
    {
        var fixture = new StepUpFixture();

        await fixture.Enforcer.AppliesAsync(
            StepUpFixture.Target(StepUpFixture.Sensitive()), StepUpFixture.Principal("Agent.Read"), true, Tenant, CancellationToken.None);

        fixture.Approvals.GetPendingTickets(Tenant).ShouldBeEmpty();
        fixture.Approvals.GetPendingTickets().ShouldBeEmpty();
    }
}
