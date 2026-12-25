namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using NSubstitute;
using Autheris.Application.Events;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Events;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;

public sealed class EventAndWebhookIntegrationTests : IClassFixture<EventAndWebhookIntegrationTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    public EventAndWebhookIntegrationTests(HostFixture factory)
    {
        _factory = factory;
    }

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Development");
            base.ConfigureWebHost(builder);
        }

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("EventAndWebhookIntegrationTests"),
            });
        }
    }

    [Fact]
    public async Task DepositDocument_PublishesDocumentDepositedEventToEventBus()
    {
        // Arrange
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-DOCADMIN");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");

        var eventBus = _factory.Services.GetRequiredService<IGatewayEventBus>();
        DocumentDepositedEvent? receivedEvent = null;

        using var sub = eventBus.Subscribe<DocumentDepositedEvent>((ev, ct) =>
        {
            receivedEvent = ev;
            return Task.CompletedTask;
        });

        var payload = JsonSerializer.Serialize(new
        {
            title = "Orders Service Architecture",
            content = "# Architecture\nMicroservice processing orders.",
            tags = new[] { "architecture", "orders" }
        });

        using var content = new StringContent(payload, Encoding.UTF8, "application/json");

        // A governance administrator may add but never replace a document; the store directory survives test runs, so use a fresh id.
        var docId = $"overview-{Guid.NewGuid():N}";

        // Act
        var response = await client.PutAsync($"/api/v1/docs/apps/orders-service/documents/architecture/{docId}", content);

        // Assert
        response.StatusCode.ShouldBe(HttpStatusCode.Created);
        await ((IGatewayEventBusDrain)eventBus).DrainAsync();
        receivedEvent.ShouldNotBeNull();
        receivedEvent.AppId.ShouldBe("orders-service");
        receivedEvent.Category.ShouldBe("architecture");
        receivedEvent.DocId.ShouldBe(docId);
        receivedEvent.Title.ShouldBe("Orders Service Architecture");
        receivedEvent.RelativePath.ShouldBe($"orders-service/architecture/{docId}");
    }

    [Fact]
    public async Task AccessPlanningService_PlanAndStateChange_PublishesDomainEvents()
    {
        // Arrange
        using var scope = _factory.Services.CreateScope();
        var planningService = scope.ServiceProvider.GetRequiredService<IAccessPlanningService>();
        var eventBus = scope.ServiceProvider.GetRequiredService<IGatewayEventBus>();

        var receivedEvents = new List<IGatewayEvent>();
        using var sub = eventBus.Subscribe<IGatewayEvent>((ev, ct) =>
        {
            lock (receivedEvents)
            {
                receivedEvents.Add(ev);
            }
            return Task.CompletedTask;
        });

        // Act 1: Plan Access
        var planReq = new AdminPlanAccessRequest(
            DatasetId: "crm.customers",
            Grants:
            [
                new PrincipalAccessGrant("david", new Dictionary<string, string> { ["email"] = "clear" }, null, DateTimeOffset.UtcNow.AddDays(30))
            ],
            Reason: "Customer onboarding verification");

        var planResult = await planningService.PlanAccessAsync(planReq, "admin-1", new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity("Test")));
        planResult.ShouldNotBeNull();

        // A state change on a table that does not exist is "not found" (no write, no event): seed the table first.
        var tables = scope.ServiceProvider.GetRequiredService<Autheris.Application.Common.Interfaces.ITableMetadataRepository>();
        await tables.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = new Autheris.Domain.Common.TableIdentifier("crm", "public", "customers"),
            Table = new Table { Id = Guid.NewGuid(), SourceName = "crm", SchemaName = "public", TableName = "customers", DisplayName = "customers", IsActive = true },
            Columns = [new TableColumn { ColumnName = "email", DataType = "TEXT" }]
        });

        // Act 2: Set Dataset State (the catalog settings service is the only writer of the lifecycle state)
        var catalog = scope.ServiceProvider.GetRequiredService<Autheris.Application.Governance.Interfaces.IDatasetCatalogAdminService>();
        var admin = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
        [
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, "S-1-5-21-ADMIN-1"),
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.NameIdentifier, "S-1-5-21-ADMIN-1"),
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Role, "GatewayAdmin"),
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Role, "GovernanceAdmin")
        ], "TestAuth"));
        var stateResult = await catalog.ApplyAsync(
            admin,
            "crm.public.customers",
            new Autheris.Application.Governance.Interfaces.DatasetCatalogEdit(null, null, null, State: "inactive", StateReason: "Maintenance mode"),
            "admin",
            CancellationToken.None);
        stateResult.IsSuccess.ShouldBeTrue();

        // Assert
        await ((IGatewayEventBusDrain)eventBus).DrainAsync();
        lock (receivedEvents)
        {
            receivedEvents.ShouldContain(e => e is AccessPlanCreatedEvent && ((AccessPlanCreatedEvent)e).DatasetId == "crm.customers");
            receivedEvents.ShouldContain(e => e is DatasetStateChangedEvent && ((DatasetStateChangedEvent)e).DatasetId == "crm.public.customers");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Retries_bounded()
    {
        var audit = new Autheris.Tests.Common.Fakes.InMemoryAuditWriter();
        var attempts = 0;
        var handler = new CountingFailHandler(() => Interlocked.Increment(ref attempts));
        var clientFactory = NSubstitute.Substitute.For<IHttpClientFactory>();
        clientFactory.CreateClient(Autheris.Application.Security.EgressIntegrations.GovernanceNotifications)
            .Returns(_ => new HttpClient(handler, disposeHandler: false));

        var dispatcher = new Autheris.Application.Governance.Notifications.GovernanceNotificationDispatcher(
            audit,
            Microsoft.Extensions.Options.Options.Create(new Domain.Options.GovernanceNotificationOptions
            {
                Webhook = new Domain.Options.GovernanceNotificationWebhookSettings
                {
                    Url = "https://hooks.example.com/dg"
                }
            }),
            clientFactory);

        var ok = await dispatcher.TryDispatchAsync(new Autheris.Application.Governance.Notifications.GovernanceNotificationMessage(
            "SELF_GRANT", "entra", "user:it", "Bounded retry check.", DateTimeOffset.UtcNow));

        ok.ShouldBeFalse();
        attempts.ShouldBeInRange(1, 3);
        audit.Entries.ShouldContain(e => e.EventType == Domain.Audit.AuditEventTypes.WebhookDeliveryFailed);
    }

    private sealed class CountingFailHandler(Action onSend) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, System.Threading.CancellationToken cancellationToken)
        {
            onSend();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        }
    }
}
