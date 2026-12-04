namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Subscriptions;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using HotChocolate;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SubscriptionHitLStepUpSecurityTests
{
    private const string Approver = "sec-approver";

    private sealed class OneEventChannel(TableIdentifier table) : ICdcEventChannel
    {
        public async IAsyncEnumerable<CdcEvent> SubscribeAsync(string topic, [EnumeratorCancellation] CancellationToken ct = default)
        {
            yield return new CdcEvent("e1", table, CdcOperation.Insert, "default", null, new Dictionary<string, object?> { ["id"] = 1 }, DateTimeOffset.UtcNow);
            await Autheris.Tests.Common.Hang.UntilCancelledAsync(ct).ConfigureAwait(false);
        }

        public ValueTask PublishAsync(CdcEvent cdcEvent, CancellationToken ct = default) => ValueTask.CompletedTask;
    }

    private sealed class AllowAllRlsEnforcer : IStreamRlsPolicyEnforcer
    {
        public ValueTask<StreamSecurityDecision> EvaluateAndMaskAsync(CdcEvent cdcEvent, ClaimsPrincipal subscriber, CancellationToken ct = default) =>
            ValueTask.FromResult(StreamSecurityDecision.Allowed(new Dictionary<string, object?> { ["id"] = 1 }));
    }

    private sealed class Harness
    {
        public required HitLHttpTestFixture Fixture { get; init; }
        public required HitLStepUpTicketContext TicketContext { get; init; }
        public required IServiceProvider Services { get; init; }
        public required DefaultHttpContext HttpContext { get; init; }
    }

    private static Harness Build()
    {
        var fx = new HitLHttpTestFixture();
        var ticketContext = new HitLStepUpTicketContext();
        var gateway = Options.Create(new GatewayOptions { GraphQL = new GraphQLOptions { MaxSubscriptionsPerSubject = 10 } });
        var governor = new CdcSubscriptionGovernor(gateway, NullLogger<CdcSubscriptionGovernor>.Instance);
        var resolver = new StubTableAccessResolver((principal, table) =>
        {
            var meta = fx.MetadataRepo.Peek(table) ?? throw new TableNotFoundException(table);
            var ungranted = table.Equals(HitLHttpTestFixture.UngrantedSecretTable);
            var decision = ungranted
                ? TableAccessDecision.Denied(table, "no consent")
                : TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
            return new ResolvedTableAccess(meta, decision, new TenantId("default"), principal!.GetUserSid() ?? new Sid("anonymous"), principal!);
        });
        var httpContext = new DefaultHttpContext();
        var services = new ServiceCollection()
            .AddSingleton(gateway)
            .AddSingleton(governor)
            .AddSingleton<ITableAccessResolver>(resolver)
            .AddSingleton<IAuditLogRepository>(fx.AuditRepo)
            .AddSingleton<Autheris.Application.DataSources.IDataSourceTransportGate>(HitLHttpTestFixture.AllowingGate.Instance)
            .AddSingleton<IHttpContextAccessor>(new HttpContextAccessor { HttpContext = httpContext })
            .AddSingleton<IHitLStepUpTicketContext>(ticketContext)
            .AddSingleton<IHitLStepUpEnforcer>(fx.CreateEnforcer(ticketContext))
            .BuildServiceProvider();
        return new Harness { Fixture = fx, TicketContext = ticketContext, Services = services, HttpContext = httpContext };
    }

    private static IAsyncEnumerator<StreamCdcEvent> Subscribe(Harness h, ClaimsPrincipal user, TableIdentifier table, CancellationToken ct = default) =>
        new Subscription()
            .SubscribeToTableEventsAsync($"{table.Domain}.{table.Schema}.{table.TableName}", null, new OneEventChannel(table), new AllowAllRlsEnforcer(), h.Services, user, ct)
            .GetAsyncEnumerator(ct);

    [Fact]
    public async Task Subscription_RestrictedScope_StepUpTable_RequiresStepUp()
    {
        var h = Build();
        using var cts = new CancellationTokenSource();

        await using var first = Subscribe(h, h.Fixture.AgentAlice, HitLHttpTestFixture.SecretTable, cts.Token);
        var ex = await Should.ThrowAsync<GraphQLException>(async () => await first.MoveNextAsync());
        ex.Errors[0].Code.ShouldBe(HitLStepUpRequiredException.Code);
        var ticketId = ex.Errors[0].Extensions!["ticketId"]!.ToString()!;
        ticketId.ShouldNotBeNullOrWhiteSpace();
        h.Fixture.PendingChallengeCount.ShouldBe(1);

        await h.Fixture.ApproveAsync(ticketId, Approver);
        h.TicketContext.SetSuppliedTicketId(ticketId);

        await using var second = Subscribe(h, h.Fixture.AgentAlice, HitLHttpTestFixture.SecretTable, cts.Token);
        (await second.MoveNextAsync()).ShouldBeTrue();
        second.Current.Table.ShouldContain("salaries");
    }

    [Fact]
    public async Task Subscription_RestrictedScope_InvisibleTable_KeepsExistingErrorNoTicket()
    {
        var h = Build();

        await using var denied = Subscribe(h, h.Fixture.AgentAlice, HitLHttpTestFixture.UngrantedSecretTable);
        var ex = await Should.ThrowAsync<GraphQLException>(async () => await denied.MoveNextAsync());

        ex.Errors[0].Code.ShouldBe("FORBIDDEN");
        (ex.Errors[0].Extensions?.ContainsKey("ticketId") ?? false).ShouldBeFalse();
        h.Fixture.PendingChallengeCount.ShouldBe(0);

        await using var missing = Subscribe(h, h.Fixture.AgentAlice, HitLHttpTestFixture.MissingTable);
        var missingEx = await Should.ThrowAsync<GraphQLException>(async () => await missing.MoveNextAsync());
        missingEx.Errors[0].Code.ShouldBe("FORBIDDEN");
        h.Fixture.PendingChallengeCount.ShouldBe(0);
    }

    [Fact]
    public async Task Subscription_UnrestrictedToken_Unaffected()
    {
        var h = Build();
        using var cts = new CancellationTokenSource();

        await using var stream = Subscribe(h, h.Fixture.HumanCarol, HitLHttpTestFixture.SecretTable, cts.Token);

        (await stream.MoveNextAsync()).ShouldBeTrue();
        h.Fixture.PendingChallengeCount.ShouldBe(0);
    }

    [Fact]
    public async Task Subscription_ConnectionInitTicket_IsAppliedFromHttpContextItems()
    {
        var h = Build();
        using var cts = new CancellationTokenSource();

        await using var first = Subscribe(h, h.Fixture.AgentAlice, HitLHttpTestFixture.SecretTable, cts.Token);
        var ex = await Should.ThrowAsync<GraphQLException>(async () => await first.MoveNextAsync());
        var ticketId = ex.Errors[0].Extensions!["ticketId"]!.ToString()!;
        await h.Fixture.ApproveAsync(ticketId, Approver);

        h.HttpContext.Items[SubscriptionStepUpGuard.ConnectionTicketItemKey] = ticketId;

        await using var second = Subscribe(h, h.Fixture.AgentAlice, HitLHttpTestFixture.SecretTable, cts.Token);
        (await second.MoveNextAsync()).ShouldBeTrue();
    }

    [Fact]
    public void ConnectionInitPayload_TicketIsNormalized()
    {
        using var doc = JsonDocument.Parse("""{"hitlTicket":" abc-123 ","other":1}""");
        SubscriptionStepUpGuard.ReadTicket(doc.RootElement).ShouldBe("abc-123");

        using var bad = JsonDocument.Parse("""{"hitlTicket":"bad value!"}""");
        SubscriptionStepUpGuard.ReadTicket(bad.RootElement).ShouldBeNull();

        SubscriptionStepUpGuard.ReadTicket(new Dictionary<string, object?> { ["hitlTicket"] = "t-1" }).ShouldBe("t-1");
        SubscriptionStepUpGuard.ReadTicket(new Dictionary<string, object?>()).ShouldBeNull();
    }
}
