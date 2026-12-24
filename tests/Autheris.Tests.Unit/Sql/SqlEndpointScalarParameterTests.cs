namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Sql.Endpoints.Interfaces;
using Autheris.Application.Sql.Endpoints.Services;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>A scalar endpoint parameter converts like a list element and like a default: strict number grammar, instants without offset are UTC.</summary>
public sealed class SqlEndpointScalarParameterTests
{
    private static readonly ClaimsPrincipal User = new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "u")], "Test"));

    private static (SqlEndpointExecutionService Service, StubGovernedSqlExecutionService Governed) Service(Type clrType)
    {
        var registry = new InMemorySqlEndpointRegistry();
        registry.Register(new SqlEndpointDefinition("q", "q", "SELECT id FROM t WHERE a = @p", Parameters: [new SqlEndpointParameter("p", "@p", clrType, IsRequired: true)]));
        var governed = new StubGovernedSqlExecutionService();
        return (new SqlEndpointExecutionService(registry, governed, Options.Create(new GatewayOptions())), governed);
    }

    [Theory]
    [InlineData(typeof(decimal), "1,5")]
    [InlineData(typeof(double), "1,5")]
    [InlineData(typeof(int), "1,5")]
    [InlineData(typeof(long), "1,500")]
    public async Task ThousandsSeparatorInANumber_IsRefused(Type type, string text)
    {
        var (service, governed) = Service(type);

        await Should.ThrowAsync<ArgumentException>(() =>
            service.ExecuteEndpointAsync("q", new Dictionary<string, object?> { ["p"] = text }, User, SqlEndpointInvocation.Get));

        governed.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task PlainDecimal_IsBound()
    {
        var (service, governed) = Service(typeof(decimal));

        await service.ExecuteEndpointAsync("q", new Dictionary<string, object?> { ["p"] = "1.5" }, User, SqlEndpointInvocation.Get);

        governed.Requests.Single().Parameters!["p"].ShouldBe(1.5m);
    }

    [Fact]
    public async Task InstantWithoutOffset_IsReadAsUtc()
    {
        var (service, governed) = Service(typeof(DateTimeOffset));

        await service.ExecuteEndpointAsync("q", new Dictionary<string, object?> { ["p"] = "2026-01-01" }, User, SqlEndpointInvocation.Get);

        governed.Requests.Single().Parameters!["p"].ShouldBe(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
    }
}
