namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections.Generic;
using System.Linq;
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
using Autheris.Domain.Security;
using Autheris.GraphQL.Subscriptions;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Autheris.Tests.Unit.TestSupport;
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

    [Fact]
    [Trait("Category", "Security")]
    public void EndsStream_AllTablesStream_ContinuesPastTableDenialsAndEndsOnIdentityDenials()
    {
        var tableDenial = StreamSecurityDecision.Denied("Access denied by access policy");

        Subscription.EndsStream(null, tableDenial).ShouldBeFalse();
        Subscription.EndsStream(null, StreamSecurityDecision.IdentityDenied("Token expired")).ShouldBeTrue();
        Subscription.EndsStream(DefaultOrders, tableDenial).ShouldBeTrue();
        Subscription.EndsStream(DefaultOrders, StreamSecurityDecision.Denied("Filtered by row-level security")).ShouldBeFalse();
    }

    private sealed class OneEventChannel(TableIdentifier table) : ICdcEventChannel
    {
        public async IAsyncEnumerable<CdcEvent> SubscribeAsync(string topic, [EnumeratorCancellation] CancellationToken ct = default)
        {
            yield return new CdcEvent("e1", table, CdcOperation.Insert, null, new Dictionary<string, object?> { ["id"] = 1 }, DateTimeOffset.UtcNow);
            await Autheris.Tests.Common.Hang.UntilCancelledAsync(ct).ConfigureAwait(false);
        }

        public ValueTask PublishAsync(CdcEvent cdcEvent, CancellationToken ct = default) => ValueTask.CompletedTask;
    }

    private sealed class GraphQlOnlyGate : Autheris.Application.DataSources.IDataSourceTransportGate
    {
        public Autheris.Domain.Options.DataSources.DataSourceTransportFlags Ingress => Autheris.Domain.Options.DataSources.DataSourceTransportFlags.GraphQL;
        public IReadOnlyList<string> CheckedSources => [];
        public Task EnsureAsync(string? dataSourceName, CancellationToken ct = default) => Task.CompletedTask;
        public Task EnsureAllAsync(IEnumerable<string?> dataSourceNames, CancellationToken ct = default) => Task.CompletedTask;
        public Task EnsureCatalogSourcesAsync(IEnumerable<string?> catalogSourceNames, CancellationToken ct = default) => Task.CompletedTask;
        public Task EnsureCatalogSourceAsync(string? catalogSourceName, CancellationToken ct = default) => Task.CompletedTask;
        public bool IsAllowed(string? dataSourceName) => true;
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

    private static Harness Build(bool stepUpEnabled = true)
    {
        var fx = new HitLHttpTestFixture();
        var ticketContext = new HitLStepUpTicketContext();
        var gateway = Options.Create(new GatewayOptions { HitLStepUp = new HitLStepUpOptions { Enabled = stepUpEnabled }, GraphQL = new GraphQLOptions { MaxSubscriptionsPerSubject = 10 } });
        var governor = new CdcSubscriptionGovernor(gateway, NullLogger<CdcSubscriptionGovernor>.Instance);
        var resolver = new StubTableAccessResolver((principal, table) =>
        {
            var meta = fx.MetadataRepo.Peek(table) ?? throw new TableNotFoundException(table);
            var ungranted = table.Equals(HitLHttpTestFixture.UngrantedSecretTable);
            var decision = ungranted
                ? TableAccessDecision.Denied(table, "no consent")
                : TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
            return new ResolvedTableAccess(meta, decision, principal!.GetUserSid() ?? new Sid("anonymous"), principal!);
        });
        var httpContext = new DefaultHttpContext();
        var services = new ServiceCollection()
            .AddSingleton(gateway)
            .AddSingleton(governor)
            .AddSingleton<ITableAccessResolver>(resolver)
            .AddSingleton<IAuditLogRepository>(fx.AuditRepo)
            .AddSingleton<Autheris.Application.DataSources.IDataSourceTransportGate>(new GraphQlOnlyGate())
            .AddSingleton<IHttpContextAccessor>(new HttpContextAccessor { HttpContext = httpContext })
            .AddSingleton<IHitLStepUpTicketContext>(ticketContext)
            .AddSingleton<IHitLStepUpEnforcer>(fx.CreateEnforcer(ticketContext))
            .BuildServiceProvider();
        return new Harness { Fixture = fx, TicketContext = ticketContext, Services = services, HttpContext = httpContext };
    }

    private static IAsyncEnumerator<StreamCdcEvent> Subscribe(Harness h, ClaimsPrincipal user, TableIdentifier table, CancellationToken ct = default) =>
        new Subscription()
            .SubscribeToTableEventsAsync($"{table.Domain}.{table.Schema}.{table.TableName}", new OneEventChannel(table), new AllowAllRlsEnforcer(), h.Services, user, ct)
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
    public async Task Subscription_UnrestrictedToken_StepUpTable_RequiresStepUp()
    {
        // Step-up applies to every caller (#1720): a token without a restricted scope gets the same challenge and no event.
        var h = Build();
        using var cts = new CancellationTokenSource();

        await using var stream = Subscribe(h, h.Fixture.HumanCarol, HitLHttpTestFixture.SecretTable, cts.Token);
        var ex = await Should.ThrowAsync<GraphQLException>(async () => await stream.MoveNextAsync());

        ex.Errors[0].Code.ShouldBe(HitLStepUpRequiredException.Code);
        ex.Errors[0].Extensions!["ticketId"]!.ToString().ShouldNotBeNullOrWhiteSpace();
        h.Fixture.PendingChallengeCount.ShouldBe(1);
    }

    private static IAsyncEnumerator<StreamCdcEvent> SubscribeAll(Harness h, ClaimsPrincipal user, CancellationToken ct = default) =>
        new Subscription()
            .SubscribeToTableEventsAsync("cdc_all", new OneEventChannel(HitLHttpTestFixture.SecretTable), new AllowAllRlsEnforcer(), h.Services, user, ct)
            .GetAsyncEnumerator(ct);

    private static ClaimsPrincipal WithRole(ClaimsPrincipal user, string role)
    {
        var identity = new ClaimsIdentity(user.Claims, "TestAuth");
        identity.AddClaim(new Claim(ClaimTypes.Role, role));
        return Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(identity));
    }

    /// <summary>A channel the test feeds event by event (the stream reads it as a live topic).</summary>
    private sealed class ScriptedChannel : ICdcEventChannel
    {
        private readonly System.Threading.Channels.Channel<CdcEvent> _events = System.Threading.Channels.Channel.CreateUnbounded<CdcEvent>();

        public void Emit(string eventId, TableIdentifier table) =>
            _events.Writer.TryWrite(new CdcEvent(eventId, table, CdcOperation.Insert, null, new Dictionary<string, object?> { ["id"] = 1 }, DateTimeOffset.UtcNow)).ShouldBeTrue();

        public async IAsyncEnumerable<CdcEvent> SubscribeAsync(string topic, [EnumeratorCancellation] CancellationToken ct = default)
        {
            await foreach (var e in _events.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                yield return e;
            }
        }

        public ValueTask PublishAsync(CdcEvent cdcEvent, CancellationToken ct = default) => ValueTask.CompletedTask;
    }

    private static IAsyncEnumerator<StreamCdcEvent> SubscribeAll(Harness h, ClaimsPrincipal user, ICdcEventChannel channel, CancellationToken ct) =>
        new Subscription()
            .SubscribeToTableEventsAsync("cdc_all", channel, new AllowAllRlsEnforcer(), h.Services, user, ct)
            .GetAsyncEnumerator(ct);

    private static async Task<StreamCdcEvent> NextAsync(IAsyncEnumerator<StreamCdcEvent> stream)
    {
        (await stream.MoveNextAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(30))).ShouldBeTrue();
        return stream.Current;
    }

    public static TheoryData<string> AdminKinds => new() { "agent", "human" };

    [Theory]
    [MemberData(nameof(AdminKinds))]
    public async Task Subscription_CdcAll_DropsStepUpTableEvents_StreamsOtherTables(string kind)
    {
        // Step-up applies to every caller (#1720), and an all-tables stream cannot carry a per-event approval: the events of step-up
        // tables are dropped for every caller (no row, no table name, no metadata); other tables stream as before. No challenge is raised.
        var h = Build();
        var admin = WithRole(kind == "agent" ? h.Fixture.AgentAlice : h.Fixture.HumanCarol, "GovernanceAdmin");
        var channel = new ScriptedChannel();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        channel.Emit("s1", HitLHttpTestFixture.SecretTable);
        channel.Emit("p1", HitLHttpTestFixture.PublicTable);
        channel.Emit("c1", HitLHttpTestFixture.ClassifiedTable);
        channel.Emit("s2", HitLHttpTestFixture.SecondSecretTable);
        channel.Emit("p2", HitLHttpTestFixture.PublicTable);

        await using var stream = SubscribeAll(h, admin, channel, cts.Token);
        var delivered = new[] { await NextAsync(stream), await NextAsync(stream) };

        delivered.Select(e => e.EventId).ShouldBe(["p1", "p2"]);
        delivered.ShouldAllBe(e => e.Table.Contains("public_departments"));
        h.Fixture.PendingChallengeCount.ShouldBe(0);
    }

    private static readonly TableIdentifier DefaultOrders = new("default", "public", "orders");
    private static readonly TableIdentifier SalesOrdersStepUp = new("sales", "dbo", "orders");
    private static readonly TableIdentifier HrOrdersUnreadable = new("hr", "core", "orders");

    /// <summary>Adds same-name tables in several sources: the default one is readable, one is a step-up table, one the caller cannot read.</summary>
    private static Harness BuildWithSameNameTables()
    {
        var h = Build();
        foreach (var id in new[] { DefaultOrders, SalesOrdersStepUp, HrOrdersUnreadable })
        {
            h.Fixture.MetadataRepo.Add(new TableMetadata
            {
                Identifier = id,
                Table = new Table { SourceName = id.Domain, SourceType = "PostgreSQL", SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
                Columns = [new TableColumn { ColumnName = "id", DataType = "int" }],
                PrimaryKeyColumns = ["id"]
            });
        }

        h.Fixture.ProtectionProvider.Classes[SalesOrdersStepUp] = ProtectionClass.Secret;
        return h;
    }

    private static IAsyncEnumerator<StreamCdcEvent> SubscribeTable(Harness h, ClaimsPrincipal user, string table, ICdcEventChannel channel, CancellationToken ct) =>
        new Subscription()
            .SubscribeToTableEventsAsync(table, channel, new AllowAllRlsEnforcer(), h.Services, user, ct)
            .GetAsyncEnumerator(ct);

    [Fact]
    public async Task Subscription_OnePartName_SameNameStepUpTableInOtherSource_NotDeliveredWithoutChallenge()
    {
        var h = BuildWithSameNameTables();
        var channel = new ScriptedChannel();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        channel.Emit("secret", SalesOrdersStepUp);
        channel.Emit("default", DefaultOrders);

        await using var stream = SubscribeTable(h, h.Fixture.AgentAlice, "orders", channel, cts.Token);

        var delivered = await NextAsync(stream);
        delivered.EventId.ShouldBe("default");
        delivered.Table.ShouldBe(DefaultOrders.ToQualifiedName());
        h.Fixture.PendingChallengeCount.ShouldBe(0);
    }

    [Fact]
    public async Task Subscription_OnePartName_SameNameUnreadableTableInOtherSource_NotDelivered()
    {
        var h = BuildWithSameNameTables();
        var channel = new ScriptedChannel();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        channel.Emit("unreadable", HrOrdersUnreadable);
        channel.Emit("default", DefaultOrders);

        await using var stream = SubscribeTable(h, h.Fixture.HumanCarol, "orders", channel, cts.Token);

        (await NextAsync(stream)).EventId.ShouldBe("default");
    }

    [Fact]
    public async Task Subscription_QualifiedName_SameSchemaAndNameInOtherSource_NotDelivered()
    {
        // The table topic carries schema and name but not the source: the source is checked per event.
        var h = Build();
        var otherSource = new TableIdentifier("other", HitLHttpTestFixture.PublicTable.Schema, HitLHttpTestFixture.PublicTable.TableName);
        var channel = new ScriptedChannel();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        channel.Emit("other", otherSource);
        channel.Emit("own", HitLHttpTestFixture.PublicTable);

        var t = HitLHttpTestFixture.PublicTable;
        await using var stream = SubscribeTable(h, h.Fixture.HumanCarol, $"{t.Domain}.{t.Schema}.{t.TableName}", channel, cts.Token);

        (await NextAsync(stream)).EventId.ShouldBe("own");
    }

    [Fact]
    public async Task Subscription_OnePartName_AdmittedTableEvents_StreamAsBefore()
    {
        var h = BuildWithSameNameTables();
        var channel = new ScriptedChannel();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        channel.Emit("d1", DefaultOrders);
        channel.Emit("d2", DefaultOrders);

        await using var stream = SubscribeTable(h, h.Fixture.AgentAlice, "orders", channel, cts.Token);

        (await NextAsync(stream)).EventId.ShouldBe("d1");
        (await NextAsync(stream)).EventId.ShouldBe("d2");
        h.Fixture.PendingChallengeCount.ShouldBe(0);
    }

    [Fact]
    public void IsAdmittedTable_ComparesSourceSchemaAndName()
    {
        CdcEvent Event(TableIdentifier t) => new("e", t, CdcOperation.Insert, null, null, DateTimeOffset.UtcNow);

        Subscription.IsAdmittedTable(DefaultOrders, Event(new TableIdentifier("DEFAULT", "Public", "Orders"))).ShouldBeTrue();
        Subscription.IsAdmittedTable(DefaultOrders, Event(SalesOrdersStepUp)).ShouldBeFalse();
        Subscription.IsAdmittedTable(DefaultOrders, Event(new TableIdentifier("default", "dbo", "orders"))).ShouldBeFalse();
        Subscription.IsAdmittedTable(null, Event(SalesOrdersStepUp)).ShouldBeTrue();
    }

    [Fact]
    public async Task Subscription_CdcAll_TableBecomesStepUpMidStream_StopsEmitting()
    {
        var h = Build();
        var channel = new ScriptedChannel();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var stream = SubscribeAll(h, WithRole(h.Fixture.HumanCarol, "GovernanceAdmin"), channel, cts.Token);

        channel.Emit("p1", HitLHttpTestFixture.PublicTable);
        (await NextAsync(stream)).EventId.ShouldBe("p1");

        // The table turns into a step-up table (protection class SECRET) while the stream is open.
        h.Fixture.ProtectionProvider.Classes[HitLHttpTestFixture.PublicTable] = ProtectionClass.Secret;
        channel.Emit("p2", HitLHttpTestFixture.PublicTable);
        channel.Emit("o1", HitLHttpTestFixture.UngrantedPlainTable);

        var next = await NextAsync(stream);
        next.EventId.ShouldBe("o1");
        next.Table.ShouldNotContain("public_departments");
    }

    [Fact]
    public async Task Subscription_CdcAll_Admin_AllowedWhenStepUpDisabled()
    {
        var h = Build(stepUpEnabled: false);
        using var cts = new CancellationTokenSource();

        await using var stream = SubscribeAll(h, WithRole(h.Fixture.HumanCarol, "GovernanceAdmin"), cts.Token);

        (await stream.MoveNextAsync()).ShouldBeTrue();
    }

    [Fact]
    public async Task Subscription_ApprovedConnectionInitTicket_Succeeds()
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
    public async Task Subscription_SecondSubscribeSameConnection_RequiresNewTicket()
    {
        var h = Build();
        using var cts = new CancellationTokenSource();
        await using var first = Subscribe(h, h.Fixture.AgentAlice, HitLHttpTestFixture.SecretTable, cts.Token);
        var ex = await Should.ThrowAsync<GraphQLException>(async () => await first.MoveNextAsync());
        await h.Fixture.ApproveAsync(ex.Errors[0].Extensions!["ticketId"]!.ToString()!, Approver);
        h.HttpContext.Items[SubscriptionStepUpGuard.ConnectionTicketItemKey] = ex.Errors[0].Extensions!["ticketId"]!.ToString()!;

        await using var second = Subscribe(h, h.Fixture.AgentAlice, HitLHttpTestFixture.SecretTable, cts.Token);
        (await second.MoveNextAsync()).ShouldBeTrue();

        // The one-shot ticket is handed over and removed: neither the connection items nor the ticket context keep it.
        // (The request scope is per operation, so a later subscribe starts with a fresh context and needs a new ticket.)
        h.HttpContext.Items.ContainsKey(SubscriptionStepUpGuard.ConnectionTicketItemKey).ShouldBeFalse();
        h.TicketContext.SuppliedTicketId.ShouldBeNull();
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
