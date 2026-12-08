using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using Autheris.Application.Docs.Interfaces;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Docs.Services;
using Autheris.Domain.Common;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Api;

/// <summary>Enum parse sites fail closed: fixed 400 text, no echo of the submitted value, numeric and comma forms rejected.</summary>
public sealed class ParseSiteFailClosedTests
{
    private const string Sentinel = "SENTINEL_VALUE_9137";

    private sealed class AllowAllHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(
                new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "tester")], "Test")), "Test")));
    }

    private sealed class RecordingDocLinks : IDocLinkService
    {
        public (string AppId, Autheris.Domain.Model.DocCategory Category, string DocId, bool Hidden)? Hidden { get; private set; }

        public Task<DocLinkResult> ReplaceDocumentLinksAsync(ClaimsPrincipal? principal, DocCaller caller, string appId, Autheris.Domain.Model.DocCategory category, string docId, IReadOnlyList<DocLinkTarget> targets, CancellationToken ct = default) =>
            Task.FromResult(new DocLinkResult(DocLinkOutcome.Ok, targets.Count));

        public Task<DocLinkResult> ReplaceApplicationLinksAsync(ClaimsPrincipal? principal, DocCaller caller, string appId, IReadOnlyList<DocLinkTarget> targets, CancellationToken ct = default) =>
            Task.FromResult(new DocLinkResult(DocLinkOutcome.Ok, targets.Count));

        public Task<DocLinkResult> SetDocumentHiddenAsync(ClaimsPrincipal? principal, DocCaller caller, string appId, Autheris.Domain.Model.DocCategory category, string docId, bool hidden, CancellationToken ct = default)
        {
            Hidden = (appId, category, docId, hidden);
            return Task.FromResult(new DocLinkResult(DocLinkOutcome.Ok));
        }
    }

    private static async Task<(HttpStatusCode Status, string Body)> PutDocLinkAsync(string path, string json, IDocLinkService? service = null)
    {
        using var host = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.ConfigureServices(services =>
                {
                    services.AddLogging();
                    services.AddRouting();
                    services.AddSingleton(service ?? new RecordingDocLinks());
                    services.AddAuthentication("Test").AddScheme<AuthenticationSchemeOptions, AllowAllHandler>("Test", _ => { });
                    services.AddAuthorization();
                });
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseAuthentication();
                    app.UseAuthorization();
                    app.UseEndpoints(e => e.MapDocLinkEndpoints());
                });
            })
            .Start();
        var response = await host.GetTestClient().PutAsync(path, new StringContent(json, Encoding.UTF8, "application/json"));
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    private static string Detail(string problemJson) => JsonDocument.Parse(problemJson).RootElement.GetProperty("detail").GetString()!;

    // SEC-1627-4
    [Trait("Category", "Security")]
    [Theory]
    [InlineData(Sentinel)]
    [InlineData("2")]
    [InlineData("Runbook,Guide")]
    public async Task DocLink_InvalidCategory_Returns400FixedText_NoEcho(string category)
    {
        var (status, body) = await PutDocLinkAsync(
            $"/api/v1/docs/apps/app1/documents/{Uri.EscapeDataString(category)}/doc1/discovery", "{\"hidden\":true}");

        status.ShouldBe(HttpStatusCode.BadRequest);
        Detail(body).ShouldBe("The document category is invalid.");
    }

    [Fact]
    public async Task DocLink_ValidWireCategory_IsNotRejectedAsInvalidCategory()
    {
        var service = new RecordingDocLinks();

        var (status, _) = await PutDocLinkAsync("/api/v1/docs/apps/app1/documents/api_endpoint/doc1/discovery", "{\"hidden\":true}", service);

        status.ShouldBe(HttpStatusCode.OK);
        service.Hidden.ShouldBe(("app1", Autheris.Domain.Model.DocCategory.ApiEndpoint, "doc1", true));
    }

    // SEC-1627-2, SEC-1627-4
    [Trait("Category", "Security")]
    [Theory]
    [InlineData(Sentinel)]
    [InlineData("1")]
    [InlineData("REST,MCP")]
    [InlineData("NONE")]
    [InlineData("ALL")]
    public async Task Usage_InvalidTransport_Returns400_NoEcho(string transport)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Request.QueryString = new QueryString("?transport=" + Uri.EscapeDataString(transport));
        ctx.Response.Body = new MemoryStream();

        UsageEndpoints.TryReadOptionalFilters(ctx, out _, out var error).ShouldBeFalse();

        await error!.ExecuteAsync(ctx);
        ctx.Response.StatusCode.ShouldBe(400);
        ctx.Response.Body.Position = 0;
        var body = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        Detail(body).ShouldBe("Invalid 'transport' filter value.");
    }

    [Fact]
    public void Usage_ValidSingleTransport_Parses()
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.QueryString = new QueryString("?transport=websql");
        UsageEndpoints.TryReadOptionalFilters(ctx, out _, out var error).ShouldBeTrue();
        error.ShouldBeNull();
    }

    private static async Task<(int Status, string Body)> MapAsync(Action throwing)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        var result = await VirtualFilterEndpoints.MapErrorsAsync(() => { throwing(); return Task.FromResult(Results.Ok()); }, ctx);
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    private static VirtualFilterEndpoints.FilterBody Filter(string? mode, params VirtualFilterEndpoints.ParameterBody[] parameters) =>
        new()
        {
            Source = "src",
            Sql = "SELECT 1",
            EvaluationMode = mode,
            Parameters = [.. parameters]
        };

    // SEC-1627-4
    [Trait("Category", "Security")]
    [Theory]
    [InlineData(Sentinel)]
    [InlineData("1")]
    [InlineData("LIVE,KEY_SET")]
    public async Task VirtualFilter_InvalidEvaluationMode_Returns400_NoEcho(string mode)
    {
        var (status, body) = await MapAsync(() => Filter(mode).ToModel("f", new TenantId("t")));

        status.ShouldBe(400);
        Detail(body).ShouldBe("The request is invalid.");
    }

    [Fact]
    public void VirtualFilter_KeySetWireMode_Parses() =>
        Filter("key_set").ToModel("f", new TenantId("t")).EvaluationMode.ShouldBe(Autheris.Domain.Model.RowPolicyEvaluationMode.KeySet);

    // SEC-1627-3
    [Trait("Category", "Security")]
    [Theory]
    [InlineData("1")]
    [InlineData("0")]
    [InlineData(Sentinel)]
    public async Task VirtualFilter_NumericParameterType_Returns400(string type)
    {
        var (status, body) = await MapAsync(() =>
            Filter(null, new VirtualFilterEndpoints.ParameterBody { Name = "p", Type = type }).ToModel("f", new TenantId("t")));

        status.ShouldBe(400);
        Detail(body).ShouldBe("The request is invalid.");
    }

    private static (bool Ok, UsageEndpoints.OptionalQueryFilters Filters, int? Status, string? Body) ReadUsageFilters(string query)
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = new QueryString(query);
        context.Response.Body = new MemoryStream();
        var ok = UsageEndpoints.TryReadOptionalFilters(context, out var filters, out var error);
        string? body = null;
        int? status = null;
        if (error is not null)
        {
            context.RequestServices = new ServiceCollection().AddLogging().AddProblemDetails().BuildServiceProvider();
            error.ExecuteAsync(context).GetAwaiter().GetResult();
            status = context.Response.StatusCode;
            context.Response.Body.Position = 0;
            body = new StreamReader(context.Response.Body).ReadToEnd();
        }

        return (ok, filters, status, body);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("?datasetId=3f2504e0-4f89-11d3-9a0c-0305e82c3301")]
    [InlineData("?datasetId=a.b.c.d")]
    [InlineData("?datasetId=crm.public.customers%2F")]
    [InlineData("?datasetId=")]
    public void UsageFilters_DatasetId_Guid_IsRejected(string query)
    {
        var (ok, _, status, body) = ReadUsageFilters(query);

        ok.ShouldBeFalse();
        status.ShouldBe(400);
        body!.ShouldNotContain("3f2504e0");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void UsageFilters_LegacyTableId_IsRejected()
    {
        var (ok, _, status, _) = ReadUsageFilters("?tableId=crm.public.customers");

        ok.ShouldBeFalse();
        status.ShouldBe(400);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void UsageFilters_LegacyTableId_Empty_IsRejected()
    {
        var (ok, _, status, _) = ReadUsageFilters("?tableId=");

        ok.ShouldBeFalse();
        status.ShouldBe(400);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void UsageFilters_DatasetId_IsCanonicalized()
    {
        var (ok, filters, _, _) = ReadUsageFilters("?datasetId=default.public.customers");

        ok.ShouldBeTrue();
        filters.TableId.ShouldBe("default.public.customers");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void UsageFilters_DatasetId_RepeatedValue_IsRejected()
    {
        ReadUsageFilters("?datasetId=crm.public.a&datasetId=crm.public.b").Ok.ShouldBeFalse();
        ReadUsageFilters("?datasetId=crm.public.a,crm.public.b").Ok.ShouldBeFalse();
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("?datasetId=%20crm.public.a")]
    [InlineData("?datasetId=crm.public.a%20")]
    public void UsageFilters_DatasetId_OuterWhitespace_IsRejected(string query) =>
        ReadUsageFilters(query).Ok.ShouldBeFalse();
}
