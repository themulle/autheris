namespace Autheris.Tests.Unit.Api.ApprovalInbox;

using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Endpoints.Approvals;
using Autheris.Application.Common.Paging;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;

/// <summary>Shared request builders and fake sources of the approver inbox tests.</summary>
internal static class InboxTestSupport
{
    public const string Alice = "S-1-5-21-100-200-300-1001";
    public const string Bob = "S-1-5-21-100-200-300-1002";
    public const string Tenant = "tenant-a";

    public static readonly DateTimeOffset T0 = new(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);

    private static readonly ServiceProvider Services = new ServiceCollection()
        .AddLogging()
        .AddSingleton<IListCursorCodec>(new ListCursorCodec(
            Microsoft.Extensions.Options.Options.Create(new GatewayOptions
            {
                RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "approval-inbox-cursor-test-key-0123456789" } },
            }),
            new TestHostEnvironment("Production")))
        .BuildServiceProvider();

    public static DefaultHttpContext Context(string sid, IEnumerable<Claim>? extra = null, params (string Name, string Value)[] query)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid),
            new("sub", sid),
            new("tenant_id", Tenant),
            new(ClaimTypes.Role, "GovernanceAdmin"),
        };
        if (extra is not null)
        {
            claims.AddRange(extra);
        }

        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Test")),
            RequestServices = Services,
        };
        ctx.Response.Body = new MemoryStream();
        ctx.Request.Query = new QueryCollection(query.ToDictionary(static q => q.Name, static q => new StringValues(q.Value)));
        return ctx;
    }

    public static DefaultHttpContext AppContext(params (string Name, string Value)[] query)
    {
        var ctx = Context(Alice, null, query);
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("tenant_id", Tenant), new Claim("idtyp", "app"), new Claim("azp", "client-1"), new Claim(ClaimTypes.NameIdentifier, "client-1")], "Test"));
        return ctx;
    }

    public static async Task<(int Status, string Body)> ExecuteAsync(IResult result, HttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        using var reader = new StreamReader(ctx.Response.Body);
        return (ctx.Response.StatusCode, await reader.ReadToEndAsync());
    }

    public static InboxItemDto Item(ApprovalKind kind, string id, DateTimeOffset createdAt) =>
        new(ApprovalKinds.ToWire(kind), id, createdAt, null, new InboxLinks(null, "/decision/" + id));

    public static List<string> Ids(string body)
    {
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("id").GetString()!).ToList();
    }

    public static string? NextCursor(string body)
    {
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty("nextCursor").GetString();
    }

    public static List<string>? TruncatedKinds(string body)
    {
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.TryGetProperty("truncatedKinds", out var kinds)
            ? kinds.EnumerateArray().Select(static k => k.GetString()!).ToList()
            : null;
    }

    /// <summary>A source with fixed items.</summary>
    public sealed class FixedSource(ApprovalKind kind, IReadOnlyList<InboxItemDto> items, bool truncated = false) : IApprovalInboxSource
    {
        public int Calls { get; private set; }

        public int? LastCap { get; private set; }

        public ApprovalKind Kind => kind;

        public Task<InboxSourceResult> ListAsync(HttpContext context, int cap, CancellationToken ct)
        {
            Calls++;
            LastCap = cap;
            return Task.FromResult(new InboxSourceResult(items, truncated));
        }
    }

    public sealed class FailingSource(ApprovalKind kind) : IApprovalInboxSource
    {
        public ApprovalKind Kind => kind;

        public Task<InboxSourceResult> ListAsync(HttpContext context, int cap, CancellationToken ct) =>
            throw new InvalidOperationException("the store is down: secret-connection-detail");
    }
}

/// <summary>Builds and signs cursors the way the endpoint does, to craft well-signed cursors with a bad inner position.</summary>
internal static class InboxCursorTestExtensions
{
    public static void TryCreateBindingForTest(this HttpContext context, out Autheris.Application.Common.Paging.ListCursorBinding? binding)
    {
        Autheris.Api.Endpoints.Paging.ListCursorEndpointExtensions.TryCreateBinding(context, "me.inbox", out var created, out _);
        binding = created;
    }

    public static string WrapForTest(this HttpContext context, string position, Autheris.Application.Common.Paging.ListCursorBinding binding) =>
        Autheris.Api.Endpoints.Paging.ListCursorEndpointExtensions.WrapNextCursor(context, position, binding)!;
}
