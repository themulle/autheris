namespace Autheris.Tests.Unit.VirtualFilters;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>GET of one virtual filter access profile by name.</summary>
public sealed class VirtualFilterProfileEndpointTests
{

    private static VirtualFilterAccessProfile Profile(string name) => new()
    {
        Name = name,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid("S-1-5-21-USER"),
        Scope = "src.*.*",
        Uncovered = UncoveredPolicy.Deny,
        Bindings = [new FilterBinding { FilterName = "f" }]
    };

    private static VirtualFilterAdministrationService Service(params VirtualFilterAccessProfile[] profiles)
    {
        return new VirtualFilterAdministrationService(new FixedRepository(new VirtualFilterSnapshot(1, [], profiles)), NullAuditLogRepository.Instance, Autheris.Tests.Common.Fakes.FakeRowPolicyUsageReader.None);
    }

    private sealed class FixedRepository(VirtualFilterSnapshot snapshot) : IVirtualFilterRepository
    {
        public Task<VirtualFilterSnapshot> LoadSnapshotAsync(CancellationToken ct = default) => Task.FromResult(snapshot);

        public Task<long> GetGenerationAsync(CancellationToken ct = default) => Task.FromResult(snapshot.Generation);

        public Task ApplyAsync(VirtualFilterChangeSet changes, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private static DefaultHttpContext Http(params string[] roles)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-ADMIN"),
            GroupSids = new HashSet<Sid>(),
            Roles = new HashSet<string>(roles),
            AuthenticationScheme = "Test"
        };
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
    public async Task Get_OwnProfile_Returns200WithView()
    {
        var ctx = Http("GovernanceAdmin");

        var (status, body) = await RunAsync(await VirtualFilterEndpoints.GetProfileAsync("sales", ctx, Service(Profile("sales"))), ctx);

        status.ShouldBe(200);
        using var json = JsonDocument.Parse(body);
        json.RootElement.GetProperty("name").GetString().ShouldBe("sales");
        json.RootElement.TryGetProperty("tenant", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Get_Missing_Returns404()
    {
        var ctx = Http("GovernanceAdmin");

        var (status, _) = await RunAsync(await VirtualFilterEndpoints.GetProfileAsync("nope", ctx, Service(Profile("sales"))), ctx);

        status.ShouldBe(404);
    }

    [Fact]
    public async Task Get_WithoutReadRole_Returns403()
    {
        var ctx = Http();

        var (status, _) = await RunAsync(await VirtualFilterEndpoints.GetProfileAsync("sales", ctx, Service(Profile("sales"))), ctx);

        status.ShouldBe(403);
    }
}
