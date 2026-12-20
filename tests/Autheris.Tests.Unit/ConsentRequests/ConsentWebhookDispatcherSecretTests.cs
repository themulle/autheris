namespace Autheris.Tests.Unit.ConsentRequests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Webhooks;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class ConsentWebhookDispatcherSecretTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Development", DeploymentProfile.Production, false)]
    [InlineData("Development", DeploymentProfile.Test, false)]
    [InlineData("Production", DeploymentProfile.Development, false)]
    [InlineData("Development", DeploymentProfile.Development, true)]
    [InlineData("Development", null, true)]
    [InlineData("Test", null, false)]
    public async Task ConsentWebhookDispatcher_DiWiring_GatesPlaintextSecretOnResolvedDevelopmentProfile(
        string hostEnvironmentName,
        DeploymentProfile? configuredProfile,
        bool expectedAllowed)
    {
        var systemId = Guid.NewGuid();
        var eventId = Guid.NewGuid();
        var outbox = new FakeOutbox(new PendingConsentEventDelivery(
            eventId, systemId, ConsentEventTypes.RequestCreated, eventId.ToString("D"), "{}", Now, 1, Now));
        var configRepo = Substitute.For<IConsentWorkflowConfigRepository>();
        configRepo.GetExternalWorkflowSystemAsync(systemId, Arg.Any<CancellationToken>())
            .Returns(new ExternalWorkflowSystem(
                systemId, "ServiceNow", "sn", "https://workflow.example.test/hook", "plaintext-secret",
                Enabled: true, CreatedBy: "admin", CreatedAt: Now, DisabledAt: null));

        var handler = new StubHandler();
        var clock = new FakeTimeProvider(Now);
        var gatewayOptions = new GatewayOptions { DeploymentProfile = configuredProfile };
        var retryPolicy = new WebhookRetryPolicy(gatewayOptions.Webhooks, clock, () => 1.0);
        var client = new WebhookDeliveryClient(
            new HttpClient(handler),
            Options.Create(gatewayOptions),
            retryPolicy,
            NullLogger<WebhookDeliveryClient>.Instance,
            new TestHostEnvironment(hostEnvironmentName),
            clock,
            (_, _, _) => Task.CompletedTask);
        var audit = new RecordingAuditWriter();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IHostEnvironment>(new TestHostEnvironment(hostEnvironmentName));
        services.AddSingleton(Options.Create(gatewayOptions));
        services.AddAutherisGovernance(gatewayOptions);

        services.RemoveAll<IOptions<ConsentEventsOptions>>();
        services.AddSingleton(Options.Create(new ConsentEventsOptions { MaxAttempts = 3 }));
        services.RemoveAll<IConsentEventOutbox>();
        services.AddSingleton<IConsentEventOutbox>(outbox);
        services.RemoveAll<IConsentWorkflowConfigRepository>();
        services.AddSingleton(configRepo);
        services.RemoveAll<WebhookDeliveryClient>();
        services.AddSingleton(client);
        services.RemoveAll<WebhookRetryPolicy>();
        services.AddSingleton(retryPolicy);
        services.RemoveAll<IAuditWriter>();
        services.AddSingleton<IAuditWriter>(audit);
        services.RemoveAll<TimeProvider>();
        services.AddSingleton<TimeProvider>(clock);
        services.RemoveAll<IConsentRepository>();
        services.AddSingleton(Substitute.For<IConsentRepository>());
        services.RemoveAll<IConsentApprovalRepository>();
        services.AddSingleton(Substitute.For<IConsentApprovalRepository>());
        services.RemoveAll<IAuditLogRepository>();
        services.AddSingleton(Substitute.For<IAuditLogRepository>());
        services.RemoveAll<ITableMetadataRepository>();
        services.AddSingleton(Substitute.For<ITableMetadataRepository>());
        services.RemoveAll<IConsentResolutionService>();
        services.AddSingleton(Substitute.For<IConsentResolutionService>());
        services.RemoveAll<IGovernanceDomainRepository>();
        services.AddSingleton(Substitute.For<IGovernanceDomainRepository>());
        services.RemoveAll<IGovernanceCapabilities>();
        services.AddSingleton(Substitute.For<IGovernanceCapabilities>());
        services.RemoveAll<Autheris.Infrastructure.Persistence.Dialects.IGovernanceSqlDialect>();
        services.AddSingleton(Substitute.For<Autheris.Infrastructure.Persistence.Dialects.IGovernanceSqlDialect>());
        services.RemoveAll<Autheris.Application.Governance.ConsentRequests.ISeparationOfDutiesService>();
        services.AddSingleton(Substitute.For<Autheris.Application.Governance.ConsentRequests.ISeparationOfDutiesService>());
        services.RemoveAll<Autheris.Application.ConsentRequests.Routing.IConsentWorkflowRouter>();
        services.AddSingleton(Substitute.For<Autheris.Application.ConsentRequests.Routing.IConsentWorkflowRouter>());
        services.RemoveAll<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>();
        services.AddSingleton(Substitute.For<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>());
        services.RemoveAll<Autheris.Application.State.IDistributedClusterStateProvider>();
        services.AddSingleton<Autheris.Application.State.IDistributedClusterStateProvider>(
            new Autheris.Application.State.InMemoryClusterStateProvider(clock));
        services.RemoveAll<IEventBus>();
        services.AddSingleton(Substitute.For<IEventBus>());
        services.RemoveAll<IKeyVaultSecretProvider>();
        services.AddSingleton(Substitute.For<IKeyVaultSecretProvider>());
        services.RemoveAll<Autheris.Application.Governance.Retention.IGovernanceRetentionStore>();
        services.AddSingleton(Substitute.For<Autheris.Application.Governance.Retention.IGovernanceRetentionStore>());
        services.RemoveAll<IWebhookSecretProtector>();

        using var provider = services.BuildServiceProvider();
        var dispatcher = services
            .Where(d => d.ServiceType == typeof(IHostedService) && d.ImplementationFactory is not null)
            .Select(d => d.ImplementationFactory!(provider))
            .OfType<ConsentWebhookDispatcherHostedService>()
            .Single();

        await dispatcher.RunOnceAsync("worker-1", CancellationToken.None);

        if (expectedAllowed)
        {
            handler.Calls.ShouldBe(1);
            outbox.DeliveredCount.ShouldBe(1);
            outbox.DeadLetteredCount.ShouldBe(0);
        }
        else
        {
            handler.Calls.ShouldBe(0);
            outbox.DeadLetteredCount.ShouldBe(1);
            audit.Entries.ShouldContain(e =>
                e.EventType == AuditEventTypes.WebhookDeliveryFailed &&
                e.DetailsJson.Contains(WebhookDeliveryErrorCodes.SecretMissing));
        }
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted));
        }
    }

    private sealed class RecordingAuditWriter : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeOutbox(PendingConsentEventDelivery item) : IConsentEventOutbox
    {
        private bool _claimed;
        public int DeliveredCount { get; private set; }
        public int DeadLetteredCount { get; private set; }

        public Task<long> AppendAsync(ConsentEventWrite entry, System.Data.Common.DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(1L);

        public Task<IReadOnlyList<PendingConsentEventDelivery>> ClaimDeliveriesAsync(int limit, DateTimeOffset now, TimeSpan leaseDuration, string leaseOwner, CancellationToken ct = default)
        {
            if (_claimed)
            {
                return Task.FromResult<IReadOnlyList<PendingConsentEventDelivery>>([]);
            }

            _claimed = true;
            return Task.FromResult<IReadOnlyList<PendingConsentEventDelivery>>([item]);
        }

        public Task MarkDeliveredAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset deliveredAt, CancellationToken ct = default)
        {
            DeliveredCount++;
            return Task.CompletedTask;
        }

        public Task RescheduleDeliveryAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset nextAttemptAt, CancellationToken ct = default) => Task.CompletedTask;

        public Task MarkDeadLetteredAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset deadLetteredAt, CancellationToken ct = default)
        {
            DeadLetteredCount++;
            return Task.CompletedTask;
        }

        public Task<ConsentEventFeedPage> ReadFeedAsync(long sinceSeq, int pageSize, Guid? externalSystemId = null, DateTimeOffset? retentionCutoff = null, CancellationToken ct = default) =>
            Task.FromResult(new ConsentEventFeedPage([], 0L, false));

        public Task<int> PurgeExpiredEventsAsync(DateTimeOffset olderThan, CancellationToken ct = default) => Task.FromResult(0);
    }
}
