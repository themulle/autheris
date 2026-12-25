namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Tests.Common.Governance;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

public sealed class DataContractEndpointsDryRunTests
{
    private static readonly string ValidBody = JsonSerializer.Serialize(new DataContract(
        "contract-orders",
        new TableIdentifier("acme", "sales", "orders"),
        "1.0.0",
        DataContractStatus.Active,
        ["id"],
        [new DataContractAssertion("a1", AssertionType.Freshness, "fresh", "id", Threshold: "24h")],
        new DataContractSla(24),
        "team",
        DateTimeOffset.UtcNow,
        DateTimeOffset.UtcNow));

    private static DefaultHttpContext Ctx(string query, string body, params string[] roles)
    {
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, "S-1-5-21-CALLER"), new("user_sid", "S-1-5-21-CALLER") };
        claims.AddRange(roles.Select(r => new Claim(ClaimTypes.Role, r)));
        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")),
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider()
        };
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-CALLER"),
            GroupSids = new HashSet<Sid>(),
            Roles = new HashSet<string>(roles),
            AuthenticationScheme = "Bearer"
        };
        ctx.Request.QueryString = new QueryString(query);
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static async Task<(int Status, string Body)> RunAsync(IResult result, HttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_requires_apply_policy_and_never_registers()
    {
        var engine = new CountingEngine();

        var denied = Ctx("?dryRun=true", ValidBody, "Consumer");
        (await RunAsync(await DataContractEndpoints.HandleApplyAsync(denied, engine), denied)).Status.ShouldBe(StatusCodes.Status403Forbidden);

        var allowed = Ctx("?dryRun=true", ValidBody, "ClusterAdmin");
        var (status, body) = await RunAsync(await DataContractEndpoints.HandleApplyAsync(allowed, engine), allowed);

        status.ShouldBe(StatusCodes.Status200OK);
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("contractId").GetString().ShouldBe("contract-orders");
        doc.RootElement.GetProperty("dryRun").GetBoolean().ShouldBeTrue();
        engine.Registered.ShouldBe(0);
        (await engine.ListContractsAsync()).ShouldBeEmpty();

        var real = Ctx(string.Empty, ValidBody, "ClusterAdmin");
        (await RunAsync(await DataContractEndpoints.HandleApplyAsync(real, engine), real)).Status.ShouldBe(StatusCodes.Status200OK);
        engine.Registered.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_invalid_contract_returns_400()
    {
        var engine = new CountingEngine();
        var ctx = Ctx("?dryRun=true", "{not-json", "ClusterAdmin");

        (await RunAsync(await DataContractEndpoints.HandleApplyAsync(ctx, engine), ctx)).Status.ShouldBe(StatusCodes.Status400BadRequest);

        engine.Registered.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Invalid_dryRun_value_returns_400_and_never_registers()
    {
        var engine = new CountingEngine();
        var ctx = Ctx("?dryRun=yes", ValidBody, "ClusterAdmin");

        (await RunAsync(await DataContractEndpoints.HandleApplyAsync(ctx, engine), ctx)).Status.ShouldBe(StatusCodes.Status400BadRequest);

        engine.Registered.ShouldBe(0);
    }

    private sealed class CountingEngine : IDataContractEngine
    {
        private readonly PersistentDataContractEngine _inner = Create();

        private static PersistentDataContractEngine Create()
        {
            var store = new InMemoryDataContractStore();
            return new PersistentDataContractEngine(store, new DataContractSnapshotProvider(store));
        }

        public int Registered { get; private set; }

        public Task RegisterContractAsync(DataContract contract, CancellationToken cancellationToken = default)
        {
            Registered++;
            return _inner.RegisterContractAsync(contract, cancellationToken);
        }

        public Task<DataContract?> GetContractAsync(TableIdentifier table, CancellationToken cancellationToken = default) => _inner.GetContractAsync(table, cancellationToken);

        public Task<IReadOnlyList<DataContract>> ListContractsAsync(CancellationToken cancellationToken = default) => _inner.ListContractsAsync(cancellationToken);

        public Task<bool> UpdateAssertionResultAsync(string contractId, string assertionId, bool isPassing, string? failureReason = null, CancellationToken cancellationToken = default) =>
            _inner.UpdateAssertionResultAsync(contractId, assertionId, isPassing, failureReason, cancellationToken);

        public Task<bool> IsTableHealthyAsync(TableIdentifier table, CancellationToken cancellationToken = default) => _inner.IsTableHealthyAsync(table, cancellationToken);
    }
}
