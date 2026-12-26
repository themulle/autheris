namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// The dbt health endpoints: a DbtAdmin reads and resets single tables, only a canonical GatewayAdmin resets every health state, and
/// every other role (or a GatewayAdmin asserted through ForwardAuth) is refused without touching any state.
/// </summary>
[Trait("Category", "Security")]
public sealed class DbtHealthEndpointSecurityTests
{
    private readonly DbtTestTargetMap _targetMap = new DbtTestTargetMap(new Autheris.Tests.Common.Fakes.InMemoryDbtHealthStore());
    private readonly DbtHealthCircuitBreaker _circuitBreaker;

    public DbtHealthEndpointSecurityTests() => _circuitBreaker = new DbtHealthCircuitBreaker(_targetMap, new Autheris.Tests.Common.Fakes.InMemoryDbtHealthStore(), TimeProvider.System, Microsoft.Extensions.Logging.Abstractions.NullLogger<DbtHealthCircuitBreaker>.Instance);

    [Fact]
    public async Task SEC_1502_05_DbtAdmin_QueriesAndReset_SucceedWithoutTouchingOtherTables()
    {
        var explicitTable = new TableIdentifier("warehouse", "s", "t");
        var mapped = new TableIdentifier("warehouse", "analytics", "mapped_model");
        var other = new TableIdentifier("warehouse", "s", "other");
        await _circuitBreaker.SetTableHealthAsync(explicitTable, DbtModelHealthStatus.Quarantined, []);
        await _circuitBreaker.SetTableHealthAsync(mapped, DbtModelHealthStatus.Quarantined, []);
        await _circuitBreaker.SetTableHealthAsync(other, DbtModelHealthStatus.Quarantined, []);
        MapModels(("mapped_model", mapped));

        var byDatabase = await GetAsync("?table=t&database=warehouse&schema=s", DbtAdmin());
        byDatabase.Status.ShouldBe(StatusCodes.Status200OK);
        byDatabase.Body.ShouldContain("\"status\":2");

        var byModel = await GetAsync("?table=mapped_model", DbtAdmin());
        byModel.Status.ShouldBe(StatusCodes.Status200OK);
        byModel.Body.ShouldContain("\"status\":2");

        // A table that is not a known dbt model needs an explicit database.
        (await GetAsync("?table=u", DbtAdmin())).Status.ShouldBe(StatusCodes.Status400BadRequest);

        (await ResetAsync("?table=t&database=warehouse&schema=s", DbtAdmin())).Status.ShouldBe(StatusCodes.Status204NoContent);

        (await _circuitBreaker.GetTableHealthAsync(explicitTable)).Status.ShouldBe(DbtModelHealthStatus.Healthy);
        (await _circuitBreaker.GetTableHealthAsync(other)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);
        (await _circuitBreaker.GetTableHealthAsync(mapped)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);
    }

    [Fact]
    public async Task SEC_1502_07_DbtAdmin_ResetAll_AndNonCanonicalRoles_Return403()
    {
        var first = new TableIdentifier("warehouse", "s", "t");
        var second = new TableIdentifier("lake", "s", "t");
        await _circuitBreaker.SetTableHealthAsync(first, DbtModelHealthStatus.Quarantined, []);
        await _circuitBreaker.SetTableHealthAsync(second, DbtModelHealthStatus.Quarantined, []);

        (await ResetAsync(string.Empty, DbtAdmin())).Status.ShouldBe(StatusCodes.Status403Forbidden);
        (await GetAsync("?table=t&database=warehouse&schema=s", User("TestAuth", "Consumer"))).Status.ShouldBe(StatusCodes.Status403Forbidden);
        (await GetAsync("?table=t&database=warehouse&schema=s", User("TestAuth", "GovernanceAdmin"))).Status.ShouldBe(StatusCodes.Status403Forbidden);
        (await GetAsync("?table=t&database=warehouse&schema=s", User(GatewayAdminPolicy.ForwardAuthScheme, "GatewayAdmin")))
            .Status.ShouldBe(StatusCodes.Status403Forbidden);
        (await ResetAsync(string.Empty, User(GatewayAdminPolicy.ForwardAuthScheme, "DbtAdmin", "GatewayAdmin")))
            .Status.ShouldBe(StatusCodes.Status403Forbidden);

        (await _circuitBreaker.GetTableHealthAsync(first)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);
        (await _circuitBreaker.GetTableHealthAsync(second)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);
    }

    [Fact]
    public async Task SEC_1502_08_GatewayAdmin_ReadsAndResetsEveryTable_AndResetsAll()
    {
        var first = new TableIdentifier("warehouse", "s", "t");
        var second = new TableIdentifier("lake", "s", "t");
        await _circuitBreaker.SetTableHealthAsync(first, DbtModelHealthStatus.Quarantined, []);
        await _circuitBreaker.SetTableHealthAsync(second, DbtModelHealthStatus.Quarantined, []);

        // An explicit database wins over a dbt model of the same name in the target map.
        MapModels(("t", first));
        var explicitDatabase = await GetAsync("?table=t&database=lake&schema=s", GatewayAdmin());
        explicitDatabase.Status.ShouldBe(StatusCodes.Status200OK);
        explicitDatabase.Body.ShouldContain("lake");
        explicitDatabase.Body.ShouldContain("\"status\":2");

        var all = await GetAsync(string.Empty, GatewayAdmin());
        all.Status.ShouldBe(StatusCodes.Status200OK);
        all.Body.ShouldContain("warehouse.s.t");
        all.Body.ShouldContain("lake.s.t");

        (await ResetAsync("?table=t&database=lake&schema=s", GatewayAdmin())).Status.ShouldBe(StatusCodes.Status204NoContent);
        (await _circuitBreaker.GetTableHealthAsync(second)).Status.ShouldBe(DbtModelHealthStatus.Healthy);
        (await _circuitBreaker.GetTableHealthAsync(first)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);

        (await ResetAsync(string.Empty, GatewayAdmin())).Status.ShouldBe(StatusCodes.Status204NoContent);
        (await _circuitBreaker.GetTableHealthAsync(first)).Status.ShouldBe(DbtModelHealthStatus.Healthy);
    }

    [Fact]
    public async Task SEC_1502_09_DbtAdmin_ExplicitSchema_DottedName_And_SingleTableReset()
    {
        var sales = new TableIdentifier("warehouse", "sales", "orders");
        var archive = new TableIdentifier("warehouse", "archive", "orders");
        await _circuitBreaker.SetTableHealthAsync(sales, DbtModelHealthStatus.Degraded, []);
        await _circuitBreaker.SetTableHealthAsync(archive, DbtModelHealthStatus.Quarantined, []);
        MapModels(("orders", sales));

        // An explicit schema must not collapse to the mapped model's schema.
        var byArchive = await GetAsync("?table=orders&database=warehouse&schema=archive", DbtAdmin());
        byArchive.Status.ShouldBe(StatusCodes.Status200OK);
        byArchive.Body.ShouldContain("\"schema\":\"archive\"");
        byArchive.Body.ShouldContain("\"status\":2");

        var list = await GetAsync(string.Empty, DbtAdmin());
        list.Status.ShouldBe(StatusCodes.Status200OK);
        using (var doc = JsonDocument.Parse(list.Body))
        {
            doc.RootElement.ValueKind.ShouldBe(JsonValueKind.Object);
            doc.RootElement.TryGetProperty("warehouse.sales.orders", out _).ShouldBeTrue();
            doc.RootElement.TryGetProperty("warehouse.archive.orders", out _).ShouldBeTrue();
        }

        // A dotted name that is not a known model answers 400 instead of leaking state or failing with 500.
        (await GetAsync("?table=warehouse.archive.missing_table", DbtAdmin())).Status.ShouldBe(StatusCodes.Status400BadRequest);

        (await ResetAsync("?table=orders&database=warehouse&schema=archive", DbtAdmin())).Status.ShouldBe(StatusCodes.Status204NoContent);
        (await _circuitBreaker.GetTableHealthAsync(archive)).Status.ShouldBe(DbtModelHealthStatus.Healthy);
        (await _circuitBreaker.GetTableHealthAsync(sales)).Status.ShouldBe(DbtModelHealthStatus.Degraded);
    }

    private void MapModels(params (string Model, TableIdentifier Table)[] models)
    {
        var map = new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase);
        foreach (var (model, table) in models)
        {
            map[model] = table;
        }

        _targetMap.Replace(map, new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase));
    }

    private static ClaimsPrincipal DbtAdmin() => User("TestAuth", "DbtAdmin");

    private static ClaimsPrincipal GatewayAdmin() => User("TestAuth", "GatewayAdmin");

    private static ClaimsPrincipal User(string authenticationType, params string[] roles)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, "S-1-5-21-TEST-USER"),
            new(ClaimTypes.Name, "dbt-test-user")
        };
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, authenticationType));
    }

    private Task<(int Status, string Body)> GetAsync(string query, ClaimsPrincipal user) =>
        InvokeAsync(query, user, ctx => DbtEndpoints.HandleGetHealthAsync(new ModuleRequestContext(), ctx, _circuitBreaker, _targetMap));

    private Task<(int Status, string Body)> ResetAsync(string query, ClaimsPrincipal user) =>
        InvokeAsync(query, user, ctx => DbtEndpoints.HandleResetHealthAsync(new ModuleRequestContext(), ctx, _circuitBreaker, _targetMap));

    private static async Task<(int Status, string Body)> InvokeAsync(string query, ClaimsPrincipal user, Func<HttpContext, Task<IResult>> handler)
    {
        var ctx = new DefaultHttpContext
        {
            User = user,
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider()
        };
        ctx.Request.QueryString = new QueryString(query);
        ctx.Response.Body = new MemoryStream();

        var result = await handler(ctx);
        await result.ExecuteAsync(ctx);

        ctx.Response.Body.Position = 0;
        using var reader = new StreamReader(ctx.Response.Body, Encoding.UTF8);
        return (ctx.Response.StatusCode, await reader.ReadToEndAsync());
    }
}
