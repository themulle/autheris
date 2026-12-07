namespace Autheris.Tests.Unit.Governance.TrustedDocuments;

using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Governance.TrustedDocuments;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>The app list of the trusted document admin API.</summary>
public sealed class TrustedDocumentAdminListTests
{
    private static readonly string Hash = new('a', 64);

    private readonly ITrustedDocumentRepository _repo = Substitute.For<ITrustedDocumentRepository>();

    private TrustedDocumentAdministrationService Service() =>
        new(_repo, Substitute.For<ITrustedDocumentAppRegistry>(), Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(new Autheris.Tests.Common.Fakes.InMemoryAuditLogRepository()), Options.Create(new GatewayOptions()));

    private static DefaultHttpContext Http(params string[] scopes)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-1"), new Claim("scp", string.Join(' ', scopes))], "test"));
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static async Task<(int Status, string Body)> RunAsync(IResult result, HttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    private void Snapshot(params TrustedDocumentVersionRecord[] versions) =>
        _repo.LoadTrustedDocumentSnapshotAsync(Arg.Any<CancellationToken>()).Returns(Task.FromResult(new TrustedDocumentStoreSnapshot(1, versions)));

    [Fact]
    [Trait("Category", "Security")]
    public async Task List_WithoutReadOrWriteScope_Returns403()
    {
        // SEC-1626-2
        Snapshot(new TrustedDocumentVersionRecord("shop", "1", [Hash], ["https://app.example.com"]));

        foreach (var scopes in new[] { Array.Empty<string>(), ["other:read"] })
        {
            var ctx = Http(scopes);
            var (status, _) = await RunAsync(await TrustedDocumentAdminEndpoints.ListAppsAsync(ctx, Service()), ctx);
            status.ShouldBe(403);
        }

        await _repo.DidNotReceiveWithAnyArgs().LoadTrustedDocumentSnapshotAsync(default);

        foreach (var scope in new[] { "trusted-documents:read", "trusted-documents:write" })
        {
            var ctx = Http(scope);
            var (status, _) = await RunAsync(await TrustedDocumentAdminEndpoints.ListAppsAsync(ctx, Service()), ctx);
            status.ShouldBe(200, scope);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task List_NeverEmitsHashesOrSecrets()
    {
        // SEC-1626-2
        var other = new string('b', 64);
        Snapshot(
            new TrustedDocumentVersionRecord("shop", "2", [Hash, other], ["https://app.example.com"]),
            new TrustedDocumentVersionRecord("shop", "1", [Hash], ["https://app.example.com"]),
            new TrustedDocumentVersionRecord("admin", "1", [other], ["https://admin.example.com"]));
        var ctx = Http("trusted-documents:read");

        var (status, body) = await RunAsync(await TrustedDocumentAdminEndpoints.ListAppsAsync(ctx, Service()), ctx);

        status.ShouldBe(200);
        body.ShouldNotContain(Hash);
        body.ShouldNotContain(other);
        using var json = JsonDocument.Parse(body);
        var items = json.RootElement.GetProperty("items").EnumerateArray().ToList();
        items.Select(i => i.GetProperty("appId").GetString()).ShouldBe(["admin", "shop"]);
        var shop = items[1];
        shop.GetProperty("allowedOrigins").EnumerateArray().Select(o => o.GetString()).ShouldBe(["https://app.example.com"]);
        shop.GetProperty("versions").EnumerateArray().Select(v => v.GetProperty("version").GetString()).ShouldBe(["1", "2"]);
        shop.GetProperty("versions")[1].GetProperty("hashCount").GetInt32().ShouldBe(2);
        shop.GetProperty("versions")[1].GetProperty("status").GetString().ShouldBe("active");
        json.RootElement.GetProperty("truncated").GetBoolean().ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task List_ExceedsCap_IsBoundedOrErrors()
    {
        // SEC-1626-2
        var versions = Enumerable.Range(0, TrustedDocumentAdministrationService.MaxListedApps + 5)
            .Select(i => new TrustedDocumentVersionRecord($"app{i:D5}", "1", [Hash], ["https://app.example.com"]))
            .ToArray();
        Snapshot(versions);
        var ctx = Http("trusted-documents:read");

        var (status, body) = await RunAsync(await TrustedDocumentAdminEndpoints.ListAppsAsync(ctx, Service()), ctx);

        status.ShouldBe(200);
        using var json = JsonDocument.Parse(body);
        json.RootElement.GetProperty("items").GetArrayLength().ShouldBe(TrustedDocumentAdministrationService.MaxListedApps);
        json.RootElement.GetProperty("truncated").GetBoolean().ShouldBeTrue();
    }
}
