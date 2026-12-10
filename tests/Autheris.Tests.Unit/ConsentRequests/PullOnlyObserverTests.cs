namespace Autheris.Tests.Unit.ConsentRequests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Application.Webhooks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class PullOnlyObserverTests
{
    private const string Tenant = "tenant-pull-observer";
    private static readonly DateTimeOffset FixedNow = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly Guid ObserverId = Guid.Parse("cccccccc-0000-0000-0000-000000001343");

    private static DefaultHttpContext AdminContext(bool withSecretProtector = false)
    {
        var services = new ServiceCollection().AddLogging();
        if (withSecretProtector)
        {
            var protector = NullFake.Create<IWebhookSecretProtector>((method, args) => method.Name switch
            {
                "get_" + nameof(IWebhookSecretProtector.IsAvailable) => true,
                nameof(IWebhookSecretProtector.Protect) => "protected:" + args![2],
                _ => NullFake.UseDefault
            });
            services.AddSingleton(protector);
        }

        var context = new DefaultHttpContext
        {
            RequestServices = services.BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim("tenant_id", Tenant),
                new Claim("sub", "S-1-5-21-1001"),
                new Claim(ClaimTypes.Role, "GovernanceAdmin")
            ], "Test"))
        };
        context.Response.Body = new MemoryStream();

        // The admin writes require a precondition; these cases create (or are refused before any write).
        context.Request.Headers.IfNoneMatch = "*";
        return context;
    }

    private static IConsentWorkflowConfigRepository ConfigRepoReturning(ExternalWorkflowSystem? system) =>
        NullFake.Create<IConsentWorkflowConfigRepository>((method, _) =>
            method.Name == nameof(IConsentWorkflowConfigRepository.GetExternalWorkflowSystemAsync)
                ? Task.FromResult(system)
                : NullFake.UseDefault);

    private static IConsentWorkflowAdminRepository RecordingAdminRepo(List<ExternalWorkflowSystem> saved) =>
        NullFake.Create<IConsentWorkflowAdminRepository>((method, args) =>
        {
            if (method.Name == nameof(IConsentWorkflowAdminRepository.UpsertExternalWorkflowSystemAsync))
            {
                var sys = (ExternalWorkflowSystem)args![0]!;
                saved.Add(sys);
                return Task.FromResult(sys);
            }

            return NullFake.UseDefault;
        });

    private static IHostEnvironment Production() =>
        NullFake.Create<IHostEnvironment>((method, _) =>
            method.Name == "get_" + nameof(IHostEnvironment.EnvironmentName) ? Environments.Production : NullFake.UseDefault);

    private static async Task<(int Status, string Body)> ExecuteAsync(HttpContext context, IResult result)
    {
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        using var reader = new StreamReader(context.Response.Body);
        return (context.Response.StatusCode, await reader.ReadToEndAsync());
    }

    [Fact]
    public async Task Registering_observer_without_webhookUrl_and_webhookSecret_succeeds_as_pull_only()
    {
        var saved = new List<ExternalWorkflowSystem>();
        var context = AdminContext();

        var result = await ConsentWorkflowAdminEndpoints.UpsertExternalSystemAsync(
            ObserverId,
            new ConsentWorkflowAdminEndpoints.UpsertExternalSystemRequest(
                "Pull Cockpit", "pull-cockpit-client", WebhookUrl: null, WebhookSecret: null, Role: "Observer"),
            context,
            RecordingAdminRepo(saved),
            ConfigRepoReturning(null),
            Production(),
            new FakeTimeProvider(FixedNow),
            CancellationToken.None);

        var (status, body) = await ExecuteAsync(context, result);
        status.ShouldBe(StatusCodes.Status200OK);
        var stored = saved.ShouldHaveSingleItem();
        stored.Role.ShouldBe(ExternalWorkflowSystemRole.Observer);
        stored.WebhookUrl.ShouldBe(string.Empty);
        stored.WebhookSecretProtected.ShouldBe(string.Empty);
        stored.HasWebhook.ShouldBeFalse();
        stored.IsPullOnlyObserver.ShouldBeTrue();

        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("role").GetString().ShouldBe("Observer");
        doc.RootElement.GetProperty("delivery").GetString().ShouldBe("pull");
        doc.RootElement.GetProperty("webhookUrl").ValueKind.ShouldBe(JsonValueKind.Null);
    }

    [Fact]
    public async Task Registering_observer_with_webhookUrl_stores_push_delivery_and_requires_secret()
    {
        var saved = new List<ExternalWorkflowSystem>();
        var noSecretCtx = AdminContext(withSecretProtector: true);
        var noSecretResult = await ConsentWorkflowAdminEndpoints.UpsertExternalSystemAsync(
            ObserverId,
            new ConsentWorkflowAdminEndpoints.UpsertExternalSystemRequest(
                "Push Cockpit", "push-cockpit-client", WebhookUrl: "https://cockpit.example.com/events", WebhookSecret: null, Role: "Observer"),
            noSecretCtx,
            RecordingAdminRepo(saved),
            ConfigRepoReturning(null),
            Production(),
            new FakeTimeProvider(FixedNow),
            CancellationToken.None);

        (await ExecuteAsync(noSecretCtx, noSecretResult)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        saved.ShouldBeEmpty();

        var pushCtx = AdminContext(withSecretProtector: true);
        var pushResult = await ConsentWorkflowAdminEndpoints.UpsertExternalSystemAsync(
            ObserverId,
            new ConsentWorkflowAdminEndpoints.UpsertExternalSystemRequest(
                "Push Cockpit", "push-cockpit-client", WebhookUrl: "https://cockpit.example.com/events", WebhookSecret: "s3cr3t", Role: "Observer"),
            pushCtx,
            RecordingAdminRepo(saved),
            ConfigRepoReturning(null),
            Production(),
            new FakeTimeProvider(FixedNow),
            CancellationToken.None);

        var (status, body) = await ExecuteAsync(pushCtx, pushResult);
        status.ShouldBe(StatusCodes.Status200OK);
        saved.ShouldHaveSingleItem().IsPullOnlyObserver.ShouldBeFalse();
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("delivery").GetString().ShouldBe("push");
        doc.RootElement.GetProperty("webhookUrl").GetString().ShouldBe("https://cockpit.example.com/events");
    }

    [Fact]
    public async Task Registering_observer_with_secret_but_without_webhookUrl_is_rejected_with_400()
    {
        var saved = new List<ExternalWorkflowSystem>();
        var context = AdminContext(withSecretProtector: true);

        var result = await ConsentWorkflowAdminEndpoints.UpsertExternalSystemAsync(
            ObserverId,
            new ConsentWorkflowAdminEndpoints.UpsertExternalSystemRequest(
                "Bad Cockpit", "bad-cockpit-client", WebhookUrl: null, WebhookSecret: "unexpected-secret", Role: "Observer"),
            context,
            RecordingAdminRepo(saved),
            ConfigRepoReturning(null),
            Production(),
            new FakeTimeProvider(FixedNow),
            CancellationToken.None);

        (await ExecuteAsync(context, result)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        saved.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Workflow")]
    public async Task Registering_workflow_system_without_webhookUrl_still_returns_400(string? role)
    {
        var saved = new List<ExternalWorkflowSystem>();
        var context = AdminContext();

        var result = await ConsentWorkflowAdminEndpoints.UpsertExternalSystemAsync(
            ObserverId,
            new ConsentWorkflowAdminEndpoints.UpsertExternalSystemRequest(
                "ServiceNow", "sn-client", WebhookUrl: null, WebhookSecret: null, Role: role),
            context,
            RecordingAdminRepo(saved),
            ConfigRepoReturning(null),
            Production(),
            new FakeTimeProvider(FixedNow),
            CancellationToken.None);

        (await ExecuteAsync(context, result)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        saved.ShouldBeEmpty();
    }

    [Fact]
    public async Task Dispatcher_makes_no_http_call_and_no_dead_letter_for_pull_only_observer()
    {
        var clock = new FakeTimeProvider(FixedNow);
        var eventId = Guid.NewGuid();
        var deadLettered = false;
        var outbox = NullFake.Create<IConsentEventOutbox>((method, _) => method.Name switch
        {
            nameof(IConsentEventOutbox.ClaimDeliveriesAsync) => Task.FromResult<IReadOnlyList<PendingConsentEventDelivery>>(
            [
                new PendingConsentEventDelivery(
                    eventId,
                    ObserverId,
                    Tenant,
                    ConsentEventTypes.RequestCreated,
                    eventId.ToString("D"),
                    "{}",
                    FixedNow,
                    Attempts: 1,
                    NextAttemptAt: FixedNow)
            ]),
            nameof(IConsentEventOutbox.MarkDeadLetteredAsync) => MarkDeadLetter(),
            nameof(IConsentEventOutbox.RescheduleDeliveryAsync) => MarkDeadLetter(),
            _ => NullFake.UseDefault
        });

        Task MarkDeadLetter()
        {
            deadLettered = true;
            return Task.CompletedTask;
        }

        var pullObserver = new ExternalWorkflowSystem(
            ObserverId,
            Tenant,
            "Pull Observer",
            "pull-observer-client",
            WebhookUrl: string.Empty,
            WebhookSecretProtected: string.Empty,
            Enabled: true,
            CreatedBy: "admin",
            CreatedAt: FixedNow,
            DisabledAt: null,
            Role: ExternalWorkflowSystemRole.Observer);

        var httpHandler = new RecordingHttpHandler();
        var gatewayOptions = new GatewayOptions();
        var retryPolicy = new WebhookRetryPolicy(gatewayOptions.Webhooks, clock, () => 1.0);
        var client = new WebhookDeliveryClient(
            new HttpClient(httpHandler),
            Options.Create(gatewayOptions),
            retryPolicy,
            NullLogger<WebhookDeliveryClient>.Instance,
            new TestHostEnvironment(Environments.Production),
            clock,
            (_, _, _) => Task.CompletedTask);

        var dispatcher = new ConsentWebhookDispatcherHostedService(
            outbox,
            ConfigRepoReturning(pullObserver),
            client,
            retryPolicy,
            Options.Create(new ConsentEventsOptions()),
            NullLogger<ConsentWebhookDispatcherHostedService>.Instance,
            timeProvider: clock);

        await dispatcher.RunOnceAsync("worker-1", CancellationToken.None);

        httpHandler.CallCount.ShouldBe(0);
        deadLettered.ShouldBeFalse();
    }

    private sealed class RecordingHttpHandler : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted));
        }
    }
}
