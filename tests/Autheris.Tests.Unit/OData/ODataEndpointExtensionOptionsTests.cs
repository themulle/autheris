namespace Autheris.Tests.Unit.OData;

using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

/// <summary>Issue #1596: <c>$skiptoken</c>, <c>$expand</c> and <c>$apply</c> reach the handler verbatim instead of the former 501.</summary>
[Trait("Category", "Security")]
public sealed class ODataEndpointExtensionOptionsTests
{
    private sealed class RecordingHandler(ODataQueryResult result) : IODataHandler
    {
        public ODataQueryExtensions? Extensions { get; private set; }

        public int BasicCalls { get; private set; }

        public Task<string> GetMetadataCsdlAsync(ClaimsPrincipal? principal = null, CancellationToken ct = default) => Task.FromResult(string.Empty);

        public Task<object> GetServiceDocumentAsync(string serviceRootUrl, ClaimsPrincipal? principal = null, CancellationToken ct = default) =>
            Task.FromResult<object>(new object());

        public Task<TableIdentifier?> ResolveEntitySetAsync(ClaimsPrincipal? principal, string entitySetName, CancellationToken ct = default) =>
            Task.FromResult<TableIdentifier?>(null);

        public Task<ODataQueryResult> ExecuteEntitySetQueryAsync(
            ClaimsPrincipal? principal, string serviceRootUrl, TableIdentifier table, int? top, int? skip, string? select, bool includeCount,
            IReadOnlyDictionary<string, string[]>? headers, string? orderBy = null, CancellationToken ct = default)
        {
            BasicCalls++;
            return Task.FromResult(result);
        }

        public Task<ODataQueryResult> ExecuteEntitySetQueryAsync(
            ClaimsPrincipal? principal, string serviceRootUrl, TableIdentifier table, int? top, int? skip, string? select, bool includeCount,
            IReadOnlyDictionary<string, string[]>? headers, string? orderBy, string? filter, CancellationToken ct = default)
        {
            BasicCalls++;
            return Task.FromResult(result);
        }

        public Task<ODataQueryResult> ExecuteEntitySetQueryAsync(
            ClaimsPrincipal? principal, string serviceRootUrl, TableIdentifier table, int? top, int? skip, string? select, bool includeCount,
            IReadOnlyDictionary<string, string[]>? headers, string? orderBy, string? filter, ODataQueryExtensions extensions, CancellationToken ct = default)
        {
            Extensions = extensions;
            return Task.FromResult(result);
        }
    }

    private static DefaultHttpContext Context(string query)
    {
        var context = new DefaultHttpContext();
        context.Request.Scheme = "http";
        context.Request.Host = new HostString("localhost");
        context.Request.Path = "/odata/v4/sales/dbo/orders";
        context.Request.QueryString = new QueryString(query);
        context.Response.Body = new MemoryStream();
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1"), new Claim("tenant_id", "sales")], "TestAuth"));
        return context;
    }

    [Theory]
    [InlineData("?$skiptoken=abc", "abc", null, null)]
    [InlineData("?$expand=customer", null, "customer", null)]
    [InlineData("?$apply=groupby((region))", null, null, "groupby((region))")]
    public async Task Extension_options_reach_the_handler(string query, string? skipToken, string? expand, string? apply)
    {
        var handler = new RecordingHandler(new ODataQueryResult(true, 200, new Dictionary<string, object?> { ["value"] = new List<object>() }));

        await ODataEndpoints.HandleEntitySetRequestAsync("sales", "dbo", "orders", handler, Context(query));

        handler.BasicCalls.ShouldBe(0);
        handler.Extensions.ShouldBe(new ODataQueryExtensions(skipToken, expand, apply));
    }

    [Fact]
    public async Task Repeated_extension_option_is_refused_before_the_handler()
    {
        var handler = new RecordingHandler(new ODataQueryResult(true, 200, new object()));

        var result = await ODataEndpoints.HandleEntitySetRequestAsync("sales", "dbo", "orders", handler, Context("?$skiptoken=a&$skiptoken=b"));

        ((Microsoft.AspNetCore.Http.IStatusCodeHttpResult)result).StatusCode.ShouldBe(400);
        handler.Extensions.ShouldBeNull();
    }

    [Fact]
    public async Task Suppressed_groups_set_the_header()
    {
        var handler = new RecordingHandler(new ODataQueryResult(true, 200, new Dictionary<string, object?> { ["value"] = new List<object>() }) { GroupsSuppressed = true });
        var context = Context("?$apply=groupby((region))");

        await ODataEndpoints.HandleEntitySetRequestAsync("sales", "dbo", "orders", handler, context);

        context.Response.Headers[ODataHandler.GroupsSuppressedHeader].ToString().ShouldBe("true");
    }
}
