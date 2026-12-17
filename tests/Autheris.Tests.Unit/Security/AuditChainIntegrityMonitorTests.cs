namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Notifications;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Health;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Security review 2026-10-06 (E-10, E-11): runtime chain verification and audit entries of the approval workflow.</summary>
[Trait("Category", "Security")]
public sealed class AuditChainIntegrityMonitorTests
{
    private static AuditChainIntegrityMonitor Monitor(IAuditLogRepository repo) =>
        new(repo, Options.Create(new GatewayOptions()), NullLogger<AuditChainIntegrityMonitor>.Instance);

    private static AuditChainIntegrityMonitor Monitor(IAuditLogRepository repo, IGovernanceNotificationDispatcher dispatcher) =>
        new(repo, Options.Create(new GatewayOptions()), NullLogger<AuditChainIntegrityMonitor>.Instance, notificationDispatcher: dispatcher);

    [Fact]
    public async Task Failure_notifies_dg_and_audits()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>()).Returns(false);
        var dispatcher = new RecordingDispatcher();

        (await Monitor(repo, dispatcher).VerifyNowAsync()).ShouldBeFalse();

        var message = dispatcher.Messages.ShouldHaveSingleItem();
        message.EventType.ShouldBe(AuditChainIntegrityMonitor.ViolationEventType);
        message.Summary.ShouldNotContain("http");
    }

    [Fact]
    public async Task Verification_that_cannot_complete_notifies_dg_without_exception_text()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>())
            .Returns<Task<bool>>(_ => throw new InvalidOperationException("Host=db-internal;Password=secret"));
        var dispatcher = new RecordingDispatcher();

        (await Monitor(repo, dispatcher).VerifyNowAsync()).ShouldBeFalse();

        var message = dispatcher.Messages.ShouldHaveSingleItem();
        message.EventType.ShouldBe(AuditChainIntegrityMonitor.VerificationIncompleteEventType);
        message.Summary.ShouldNotContain("Password");
    }

    [Fact]
    public async Task A_latched_violation_is_notified_once_and_again_after_recovery()
    {
        var results = new Queue<bool>([false, false, true, false]);
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>()).Returns(_ => Task.FromResult(results.Dequeue()));
        var dispatcher = new RecordingDispatcher();
        var monitor = Monitor(repo, dispatcher);

        await monitor.VerifyNowAsync();
        await monitor.VerifyNowAsync();
        dispatcher.Messages.Count.ShouldBe(1);

        await monitor.VerifyNowAsync();
        await monitor.VerifyNowAsync();
        dispatcher.Messages.Count.ShouldBe(2);
    }

    [Fact]
    public async Task A_repeatedly_incomplete_verification_is_notified_once_until_a_run_completes()
    {
        var calls = 0;
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>()).Returns<Task<bool>>(_ =>
            ++calls == 3 ? Task.FromResult(true) : throw new InvalidOperationException("down"));
        var dispatcher = new RecordingDispatcher();
        var monitor = Monitor(repo, dispatcher);

        await monitor.VerifyNowAsync();
        await monitor.VerifyNowAsync();
        dispatcher.Messages.Count.ShouldBe(1);

        await monitor.VerifyNowAsync();
        await monitor.VerifyNowAsync();
        dispatcher.Messages.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Intact_chain_sends_no_notification()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>()).Returns(true);
        var dispatcher = new RecordingDispatcher();

        await Monitor(repo, dispatcher).VerifyNowAsync();

        dispatcher.Messages.ShouldBeEmpty();
    }

    [Fact]
    public async Task Dispatcher_exception_does_not_stop_the_monitor()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>()).Returns(false, true);
        var dispatcher = new RecordingDispatcher(throws: true);
        var monitor = Monitor(repo, dispatcher);

        (await monitor.VerifyNowAsync()).ShouldBeFalse();
        monitor.IsViolated.ShouldBeTrue();

        (await monitor.VerifyNowAsync()).ShouldBeTrue();
        monitor.IsViolated.ShouldBeFalse();
    }

    [Fact]
    public async Task VerifyNow_IntactChain_IsNotViolated()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>()).Returns(true);
        var monitor = Monitor(repo);

        (await monitor.VerifyNowAsync()).ShouldBeTrue();

        monitor.IsViolated.ShouldBeFalse();
        monitor.LastRunFailed.ShouldBeFalse();
        monitor.LastCheckedAt.ShouldNotBeNull();
    }

    [Fact]
    public async Task VerifyNow_BrokenChain_IsViolated_UntilALaterRunIsIntact()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>()).Returns(false, true);
        var monitor = Monitor(repo);

        (await monitor.VerifyNowAsync()).ShouldBeFalse();
        monitor.IsViolated.ShouldBeTrue();

        (await monitor.VerifyNowAsync()).ShouldBeTrue();
        monitor.IsViolated.ShouldBeFalse();
    }

    [Fact]
    public async Task VerifyNow_RepositoryThrows_IsNotReportedAsViolation()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>())
            .Returns<Task<bool>>(_ => throw new InvalidOperationException("db down"));
        var monitor = Monitor(repo);

        (await monitor.VerifyNowAsync()).ShouldBeFalse();

        monitor.LastRunFailed.ShouldBeTrue();
        monitor.IsViolated.ShouldBeFalse(); // unknown state must not look like tampering
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task VerifyNow_ViolationThenError_StaysViolated_UntilAnIntactRun()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        var calls = 0;
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>())
            .Returns(_ => ++calls switch
            {
                1 => Task.FromResult(false),
                2 => throw new InvalidOperationException("db down"),
                _ => Task.FromResult(true)
            });
        var monitor = Monitor(repo);

        (await monitor.VerifyNowAsync()).ShouldBeFalse();
        monitor.IsViolated.ShouldBeTrue();

        // A failing run must not clear the detected violation.
        (await monitor.VerifyNowAsync()).ShouldBeFalse();
        monitor.IsViolated.ShouldBeTrue();
        monitor.LastRunFailed.ShouldBeTrue();

        (await monitor.VerifyNowAsync()).ShouldBeTrue();
        monitor.IsViolated.ShouldBeFalse();
        monitor.LastRunFailed.ShouldBeFalse();
    }

    private static Task<GatewayHealthReport> CheckHealthAsync(AuditChainIntegrityMonitor monitor, bool failReadinessOnViolation = false) =>
        HealthService(monitor, failReadinessOnViolation).CheckHealthAsync();

    private static GatewayHealthCheckService HealthService(AuditChainIntegrityMonitor monitor, bool failReadinessOnViolation = false) =>
        new(
            Options.Create(new GatewayOptions { Audit = new AuditOptions { FailReadinessOnChainViolation = failReadinessOnViolation } }),
            NullLogger<GatewayHealthCheckService>.Instance,
            auditChainMonitor: monitor);

    private static HealthCheckComponentResult AuditChainComponent(GatewayHealthReport report) =>
        System.Linq.Enumerable.Single(report.Components, c => c.Name == "AuditChain");

    [Fact]
    [Trait("Category", "Security")]
    public async Task Health_ViolationThenError_StaysUnhealthy_AndFailsReadinessOnlyOnOptIn()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        var calls = 0;
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>())
            .Returns(_ => ++calls == 1 ? Task.FromResult(false) : throw new InvalidOperationException("db down"));
        var monitor = Monitor(repo);
        await monitor.VerifyNowAsync();
        await monitor.VerifyNowAsync();

        // Default: the audit store is shared by all replicas, so the violation is reported (degraded) but readiness is unchanged.
        var report = await CheckHealthAsync(monitor);
        report.IsHealthy.ShouldBeFalse();
        report.IsReady.ShouldBeTrue();
        AuditChainComponent(report).IsHealthy.ShouldBeFalse();
        AuditChainComponent(report).AffectsReadiness.ShouldBeFalse();
        AuditChainComponent(report).Description!.ShouldContain("FAILED");
        (await HealthService(monitor).CheckReadinessAsync()).IsReady.ShouldBeTrue();

        // Opt-in: a detected violation also fails readiness.
        var optIn = await HealthService(monitor, failReadinessOnViolation: true).CheckReadinessAsync();
        optIn.IsReady.ShouldBeFalse();
        AuditChainComponent(optIn).AffectsReadiness.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Health_VerificationError_IsUnhealthyUnknown_WithoutExceptionText()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>())
            .Returns<Task<bool>>(_ => throw new InvalidOperationException("Host=db-internal;Password=secret"));
        var monitor = Monitor(repo);
        await monitor.VerifyNowAsync();

        // A run that could not complete never fails readiness, not even with the violation opt-in.
        var report = await CheckHealthAsync(monitor, failReadinessOnViolation: true);

        report.IsHealthy.ShouldBeFalse();
        report.IsReady.ShouldBeTrue();
        var component = AuditChainComponent(report);
        component.IsHealthy.ShouldBeFalse();
        component.Description!.ShouldContain("unknown");
        component.Description!.ShouldNotContain("db-internal");
        component.Description!.ShouldNotContain("secret");
    }

    [Fact]
    public async Task Health_IntactChain_IsHealthy()
    {
        var repo = Substitute.For<IAuditLogRepository>();
        repo.VerifyAuditHashChainAsync(Arg.Any<System.Threading.CancellationToken>()).Returns(true);
        var monitor = Monitor(repo);
        await monitor.VerifyNowAsync();

        var report = await CheckHealthAsync(monitor);

        AuditChainComponent(report).IsHealthy.ShouldBeTrue();
        report.IsHealthy.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Health_GovernanceDbFailure_DoesNotReturnExceptionText()
    {
        var governance = Substitute.For<IGovernanceRepository>();
        global::Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(governance);
        governance.GetAllTablesAsync(Arg.Any<System.Threading.CancellationToken>())
            .Returns<Task<System.Collections.Generic.IReadOnlyList<TableMetadata>>>(_ => throw new InvalidOperationException("Server=db-internal;Password=secret"));

        var report = await new GatewayHealthCheckService(
            Options.Create(new GatewayOptions()),
            NullLogger<GatewayHealthCheckService>.Instance,
            governanceRepository: governance).CheckHealthAsync();

        var component = System.Linq.Enumerable.Single(report.Components, c => c.Name == "GovernanceDb");
        component.IsHealthy.ShouldBeFalse();
        component.Description!.ShouldNotContain("db-internal");
        component.Description!.ShouldNotContain("secret");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SystemMetrics_HealthServiceThrows_DetailsAreFixedMessage()
    {
        var health = Substitute.For<IGatewayHealthCheckService>();
        health.CheckHealthAsync(Arg.Any<System.Threading.CancellationToken>())
            .Returns<Task<GatewayHealthReport>>(_ => throw new InvalidOperationException("Server=db-internal;Password=secret"));
        var resourceGroups = Substitute.For<Autheris.Application.Runtime.ResourceGroups.IResourceGroupManager>();
        resourceGroups.GetMetrics().Returns(new ResourceGroupMetrics(DateTimeOffset.UtcNow, Array.Empty<ResourceGroupTierMetrics>()));

        var metrics = await new Autheris.Application.Observability.GatewaySystemMetricsService(
            resourceGroups,
            NullLogger<Autheris.Application.Observability.GatewaySystemMetricsService>.Instance,
            healthCheckService: health).CollectSystemMetricsAsync();

        var component = System.Linq.Enumerable.Single(metrics.Components, c => c.ComponentName == "HealthCheckService");
        component.Status.ShouldBe("Unhealthy");
        component.Details!.ShouldNotContain("db-internal");
        component.Details!.ShouldNotContain("secret");
    }

    [Fact]
    public void BuildStepAudit_UsesApproverAsActor_AndRequestTenant()
    {
        var req = new ConsentRequest { RequesterSid = new Sid("S-REQ")};

        var entry = ConsentApprovalPolicy.BuildStepAudit(req, new Sid("S-APPROVER"), "CONSENT_APPROVAL_STEP", "APPROVED", "APPROVED", null, "EXT-123");

        entry.ActorSid.Value.ShouldBe("S-APPROVER");
        entry.EventType.ShouldBe("CONSENT_APPROVAL_STEP");
        entry.DetailsJson.ShouldContain("EXT-123");
    }

    [Fact]
    public void BuildStepAudit_TruncatesVeryLongReason()
    {
        var req = new ConsentRequest { RequesterSid = new Sid("S-REQ") };

        var entry = ConsentApprovalPolicy.BuildStepAudit(req, new Sid("S-A"), "CONSENT_REQUEST_REJECTED", "REJECTED", "REJECTED", new string('x', 5000));

        entry.DetailsJson.Length.ShouldBeLessThan(1000);
    }
}

file sealed class RecordingDispatcher(bool throws = false) : IGovernanceNotificationDispatcher
{
    public System.Collections.Generic.List<GovernanceNotificationMessage> Messages { get; } = [];

    public Task DispatchAsync(GovernanceNotificationMessage message, System.Threading.CancellationToken ct = default)
    {
        Messages.Add(message);
        return throws ? throw new InvalidOperationException("webhook down https://hooks.example/secret") : Task.CompletedTask;
    }
}
