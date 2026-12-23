using System.Security.Claims;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.GraphQL.Interceptors;
using HotChocolate.Execution;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

[Trait("Category", "Security")]
public sealed class HttpHitLStepUpOperationBindingSecurityTests
{
    private static readonly TableIdentifier Table = HitLHttpTestFixture.SecretTable;

    private static HitLStepUpRequest Read(ClaimsPrincipal user, string payload, string? ticket = null) =>
        new("http:graphql", user, "agent-alice", [new HitLStepUpTableTarget(Table)], ticket, payload);

    private static async Task<string> ApprovedTicketAsync(HitLHttpTestFixture fx, HitLStepUpTicketContext ctx, string payload)
    {
        var challenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.CreateEnforcer(ctx).EnforceAsync(Read(fx.AgentAlice, payload)).AsTask());
        await fx.ApproveAsync(challenge.TicketId, approverSid: "sec-approver");
        return challenge.TicketId;
    }

    [Fact]
    public async Task ConsumedTicket_DoesNotCoverAnotherReadOfTheSameTableInOneScope()
    {
        var fx = new HitLHttpTestFixture();
        var ctx = new HitLStepUpTicketContext();
        var ticket = await ApprovedTicketAsync(fx, ctx, "first(first:1)");
        var enforcer = fx.CreateEnforcer(ctx);

        (await enforcer.EnforceAsync(Read(fx.AgentAlice, "first(first:1)", ticket))).Allowed.ShouldBeTrue();

        // The second selection of the same table carries another payload: it needs its own approval.
        await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            enforcer.EnforceAsync(Read(fx.AgentAlice, "second(first:1000)")).AsTask());
        // The approved selection itself stays satisfied inside the scope.
        (await enforcer.EnforceAsync(Read(fx.AgentAlice, "first(first:1)"))).Allowed.ShouldBeTrue();
    }

    [Fact]
    public async Task BoundOperation_CoversEveryRootOfTheApprovedOperationWithOneTicket()
    {
        var fx = new HitLHttpTestFixture();
        var ctx = new HitLStepUpTicketContext();
        ctx.BindOperationIfUnbound(HitLStepUpOperationPayload.GraphQlSurface, "operation-payload");
        var ticket = await ApprovedTicketAsync(fx, ctx, "root-a");
        var enforcer = fx.CreateEnforcer(ctx);

        (await enforcer.EnforceAsync(Read(fx.AgentAlice, "root-a", ticket))).Allowed.ShouldBeTrue();
        (await enforcer.EnforceAsync(Read(fx.AgentAlice, "root-b"))).Allowed.ShouldBeTrue();
    }

    [Fact]
    public async Task BoundOperation_TicketOfAnotherOperationIsRejected()
    {
        var fx = new HitLHttpTestFixture();
        var other = new HitLStepUpTicketContext();
        other.BindOperationIfUnbound(HitLStepUpOperationPayload.GraphQlSurface, "operation-a");
        var ticket = await ApprovedTicketAsync(fx, other, "x");

        var ctx = new HitLStepUpTicketContext();
        ctx.BindOperationIfUnbound(HitLStepUpOperationPayload.GraphQlSurface, "operation-b");
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.CreateEnforcer(ctx).EnforceAsync(Read(fx.AgentAlice, "x", ticket)).AsTask());
    }

    private static string Sql(
        string text = "select 1",
        object? p = null,
        object? gp = null,
        string? ds = null,
        string? kind = null,
        string? transport = "WebSql") =>
        HitLStepUpOperationPayload.ForSql(
            text,
            p is null ? null : new Dictionary<string, object?> { ["id"] = p },
            gp is null ? null : new Dictionary<string, object?> { ["v"] = gp },
            ds, transport, kind);

    [Fact]
    public void SqlPayload_ParameterValueTypeDataSourceAndOutputKind_EachChangeThePayload()
    {
        var baseline = Sql(p: 5);
        Sql(p: 6).ShouldNotBe(baseline);
        Sql(p: "5").ShouldNotBe(baseline);
        Sql(p: 5, gp: 1).ShouldNotBe(baseline);
        Sql(p: 5, ds: "other").ShouldNotBe(baseline);
        Sql(p: 5, kind: "parquet").ShouldNotBe(baseline);
        Sql(p: 5, kind: "materialization").ShouldNotBe(Sql(p: 5, kind: "parquet"));
        Sql(p: 5, transport: "Trino").ShouldNotBe(baseline);
        Sql("select 2", 5).ShouldNotBe(baseline);
        Sql(p: 5).ShouldBe(baseline);
    }

    [Fact]
    public void SqlPayload_MaskedAggregatesOption_ChangesThePayload_AndOnlyWhenSet()
    {
        static string Payload(TrinoSqlEngine.MaskedAggregateMode mode) =>
            new Autheris.Application.Sql.Interfaces.GovernedSqlQueryRequest("select 1", Transport: "WebSql") { MaskedAggregates = mode }.StepUpPayload();

        Payload(TrinoSqlEngine.MaskedAggregateMode.Refuse).ShouldBe(Sql());
        Payload(TrinoSqlEngine.MaskedAggregateMode.Null).ShouldBe(Sql() + "|ma=null");
        // the marker is no part of the statement text: a text that ends with it gives another payload
        Sql("select 1|ma=null").ShouldNotBe(Payload(TrinoSqlEngine.MaskedAggregateMode.Null));
    }

    [Fact]
    public void SqlPayload_ParameterOrderDoesNotMatter()
    {
        var a = HitLStepUpOperationPayload.ForSql("s", new Dictionary<string, object?> { ["a"] = 1, ["b"] = 2 }, null, null, null, null);
        var b = HitLStepUpOperationPayload.ForSql("s", new Dictionary<string, object?> { ["b"] = 2, ["a"] = 1 }, null, null, null, null);
        a.ShouldBe(b);
    }

    [Fact]
    public void GraphQlPayload_DocumentOperationNameAndVariablesChangeThePayload()
    {
        static IReadOnlyList<IReadOnlyList<KeyValuePair<string, string>>> Vars(string value) =>
            [[new KeyValuePair<string, string>("id", value)]];

        var baseline = HitLStepUpOperationPayload.ForGraphQl("{ a }", "Op", Vars("1"));
        HitLStepUpOperationPayload.ForGraphQl("{ b }", "Op", Vars("1")).ShouldNotBe(baseline);
        HitLStepUpOperationPayload.ForGraphQl("{ a }", "Other", Vars("1")).ShouldNotBe(baseline);
        HitLStepUpOperationPayload.ForGraphQl("{ a }", "Op", Vars("2")).ShouldNotBe(baseline);
        HitLStepUpOperationPayload.ForGraphQl("{ a }", "Op", Vars("1")).ShouldBe(baseline);
    }

    public sealed class Q
    {
        public string Ping(string? id = null) => id ?? "pong";
    }

    private static async Task<(string Surface, string Payload)> RunBoundAsync(string document, string? variables)
    {
        var services = new ServiceCollection();
        services.AddScoped<IHitLStepUpTicketContext, HitLStepUpTicketContext>();
        services
            .AddGraphQLServer()
            .AddQueryType<Q>()
            .UseExceptions()
            .UseDocumentParser()
            .UseDocumentValidation()
            .UseOperationCompiler()
            .UseOperationVariableCoercion()
            // After the variables are coerced, as in the host: the binding reads their values.
            .UseRequest<StepUpOperationBindingMiddleware>()
            .UseOperationExecution();
        await using var sp = services.BuildServiceProvider();
        var executor = await sp.GetRequiredService<IRequestExecutorProvider>().GetExecutorAsync();
        using var scope = sp.CreateScope();
        var builder = OperationRequestBuilder.New().SetDocument(document).SetServices(scope.ServiceProvider);
        if (variables is not null)
        {
            builder.SetVariableValues(new Dictionary<string, object?> { ["id"] = variables });
        }

        var result = (OperationResult)await executor.ExecuteAsync(builder.Build());
        (result.Errors ?? []).ShouldBeEmpty();
        var ctx = scope.ServiceProvider.GetRequiredService<IHitLStepUpTicketContext>();
        return (ctx.OperationSurface!, ctx.CanonicalPayload!);
    }

    [Fact]
    public async Task GraphQlRequest_IsBoundToTheWholeOperationBeforeExecution()
    {
        const string doc = "query($id: String) { ping(id: $id) }";
        var (surface, payload) = await RunBoundAsync(doc, "1");
        surface.ShouldBe(HitLStepUpOperationPayload.GraphQlSurface);

        (await RunBoundAsync(doc, "1")).Payload.ShouldBe(payload);
        (await RunBoundAsync("query($id: String) {   ping(id: $id)   }", "1")).Payload.ShouldBe(payload);
        (await RunBoundAsync(doc, "2")).Payload.ShouldNotBe(payload);
        (await RunBoundAsync("query($id: String) { ping(id: $id) p2: ping(id: $id) }", "1")).Payload.ShouldNotBe(payload);
    }
}
