namespace Autheris.Tests.Unit.Connectors;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class HttpOperationArgumentsSecurityTests
{
    private static (DeclarativeHttpDataSourceExecutor Executor, List<HttpRequestMessage> Requests) CreateExecutor(
        Func<HttpRequestMessage, HttpResponseMessage>? respond = null)
    {
        var requests = new List<HttpRequestMessage>();
        var factory = new CapturingHttpClientFactory(req =>
        {
            requests.Add(req);
            return respond != null
                ? respond(req)
                : new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""[{"id":"t1"}]""", Encoding.UTF8, "application/json")
                };
        });

        var executor = new DeclarativeHttpDataSourceExecutor(
            factory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            environment: new TestHostEnvironment("Development"));
        return (executor, requests);
    }

    private static DataSourceExecutionContext CreateContext(
        HttpEndpointDescriptor endpoint,
        IReadOnlyDictionary<string, object?>? arguments = null)
    {
        var tableId = new TableIdentifier("jobs", "api", "tasks");
        var meta = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table
            {
                SourceName = "jobs",
                SchemaName = "api",
                TableName = "tasks",
                DataSourceType = DataSourceType.HttpDeclarative,
                IsActive = true,
                HttpEndpoint = endpoint
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "varchar" },
                new TableColumn { ColumnName = "title", DataType = "varchar" }
            ]
        };

        var decision = TableAccessDecision.Allowed(
            tableId,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["title"] = ColumnAccessLevel.Clear
            },
            hasUnconstrainedColumnAllow: true);

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER"),
            new Claim("tenant_id", "tenant-a")
        ], "TestAuth"));

        return new DataSourceExecutionContext(
            SourceName: "jobs",
            Metadata: meta,
            Principal: principal,
            AccessDecision: decision,
            Arguments: arguments ?? new Dictionary<string, object?>(),
            RequestedFields: ["id", "title"]);
    }

    [Fact]
    public async Task ExecuteAsync_MissingRequiredPathArgument_ThrowsNamedCode_WithZeroUpstreamRequests()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/jobs/{jobId}/tasks",
            Parameters = [new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: true)]
        };

        var ex = await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() =>
            executor.ExecuteAsync(CreateContext(endpoint)));

        ex.ErrorCode.ShouldBe(HttpEndpointErrorCodes.RequiredArgumentMissing);
        requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ExecuteAsync_EmptyOrNullRequiredQueryArgument_ThrowsNamedCode_WithZeroUpstreamRequests(string? value)
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/tasks",
            Parameters = [new HttpEndpointParameter("status", HttpParameterLocation.Query, "string", Required: true)]
        };

        var args = value is null
            ? new Dictionary<string, object?>()
            : new Dictionary<string, object?> { ["status"] = value };

        var ex = await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() =>
            executor.ExecuteAsync(CreateContext(endpoint, args)));

        ex.ErrorCode.ShouldBe(HttpEndpointErrorCodes.RequiredArgumentMissing);
        requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task ExecuteAsync_UnexpandedPlaceholderInPathTemplateWithoutParametersList_NeverHitsUpstream()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/devices/{deviceId}/history"
        };

        var ex = await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() =>
            executor.ExecuteAsync(CreateContext(endpoint)));

        ex.ErrorCode.ShouldBe(HttpEndpointErrorCodes.RequiredArgumentMissing);
        requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("../etc/passwd")]
    [InlineData("..\\windows\\win.ini")]
    [InlineData("a/b")]
    [InlineData("a%2fb")]
    [InlineData("a%5cb")]
    [InlineData("%2e%2e/secret")]
    [InlineData("%252e%252e")]
    [InlineData("bad\nheader")]
    [InlineData("bad\0nul")]
    public async Task ExecuteAsync_TraversalOrControlCharactersInPathArgs_ThrowsSecurityException_WithZeroRequests(string malicious)
    {
        var (executor, requests) = CreateExecutor();

        await Should.ThrowAsync<SecurityException>(() =>
            executor.ExecuteAsync(CreateContext(PathEndpoint(), new Dictionary<string, object?> { ["jobId"] = malicious })));

        requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData(" . ")]
    [InlineData(".%20")]
    [InlineData("%2E")]
    [InlineData("%2e")]
    [InlineData("%2e%2e")]
    [InlineData("%252E")]
    [InlineData("%20%2E%20")]
    public async Task ExecuteAsync_DotSegmentPathArgument_ThrowsSecurityException_WithZeroRequests(string dotSegment)
    {
        var (executor, requests) = CreateExecutor();

        await Should.ThrowAsync<SecurityException>(() =>
            executor.ExecuteAsync(CreateContext(PathEndpoint(), new Dictionary<string, object?> { ["jobId"] = dotSegment })));

        requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("bad\nheader")]
    [InlineData("bad\r\nX-Injected: 1")]
    [InlineData("bad\0nul")]
    public async Task ExecuteAsync_ControlCharactersInQueryArgs_ThrowsSecurityException_WithZeroRequests(string malicious)
    {
        var (executor, requests) = CreateExecutor();

        await Should.ThrowAsync<SecurityException>(() =>
            executor.ExecuteAsync(CreateContext(QueryEndpoint(), new Dictionary<string, object?> { ["filter"] = malicious })));
        await Should.ThrowAsync<SecurityException>(() =>
            executor.ExecuteAsync(CreateContext(QueryEndpoint(), new Dictionary<string, object?> { ["undeclared"] = malicious })));

        requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("TCP/IP", "TCP%2FIP")]
    [InlineData("/reports", "%2Freports")]
    [InlineData("2024/01/31", "2024%2F01%2F31")]
    [InlineData("1..10", "1..10")]
    [InlineData("..\\x", "..%5Cx")]
    [InlineData("a%2fb", "a%252fb")]
    public async Task ExecuteAsync_QueryValuesWithSlashOrDots_ReachUpstreamEscaped(string value, string expectedEscaped)
    {
        var (executor, requests) = CreateExecutor();

        await executor.ExecuteAsync(CreateContext(QueryEndpoint(), new Dictionary<string, object?>
        {
            ["filter"] = value,
            ["q"] = value
        }));

        var uri = requests.ShouldHaveSingleItem().RequestUri!;
        uri.AbsolutePath.ShouldBe("/tasks");
        uri.Query.ShouldContain("filter=" + expectedEscaped);
        uri.Query.ShouldContain("q=" + expectedEscaped);
    }

    [Fact]
    public async Task ExecutePagedRequestsAsync_CursorWithSlashAndPlus_FetchesNextPageEscaped()
    {
        var page = 0;
        var (executor, requests) = CreateExecutor(_ =>
        {
            page++;
            var body = page == 1
                ? """{"items":[{"id":"t1"}],"next_cursor":"ab/cd+ef=="}"""
                : """{"items":[{"id":"t2"}]}""";
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        });
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/tasks",
            JsonRootPath = "items",
            Pagination = new HttpPaginationConfig(
                Strategy: HttpPaginationStrategy.Cursor,
                PageParamName: "cursor",
                SizeParamName: null,
                NextCursorJsonPath: "next_cursor")
        };

        var rows = await executor.ExecuteAsync(CreateContext(endpoint));

        rows.Count.ShouldBe(2);
        requests.Count.ShouldBe(2);
        requests[0].RequestUri!.Query.ShouldNotContain("cursor=");
        requests[1].RequestUri!.AbsolutePath.ShouldBe("/tasks");
        requests[1].RequestUri!.Query.ShouldContain("cursor=ab%2Fcd%2Bef%3D%3D");
    }

    [Theory]
    [InlineData("/jobs/./{jobId}/tasks")]
    [InlineData("/jobs/{jobId}/../tasks")]
    [InlineData("/jobs/{jobId}/.")]
    public void BuildValidatedUrl_PathCollapsedByUriNormalization_ThrowsSecurityException(string pathTemplate)
    {
        var (executor, _) = CreateExecutor();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = pathTemplate
        };

        Should.Throw<SecurityException>(() =>
            executor.BuildValidatedUrl(endpoint, new Dictionary<string, object?> { ["jobId"] = "job-42" }, tenant: null));
    }

    [Theory]
    [InlineData("/jobs/{jobId}/tasks", "job 42", "/jobs/job%2042/tasks")]
    [InlineData("/jobs/{jobId}/tasks/", "j\u00f6b", "/jobs/j%C3%B6b/tasks/")]
    [InlineData("/jobs/{jobId}", "a.b", "/jobs/a.b")]
    [InlineData("/jobs/{jobId}", ".hidden", "/jobs/.hidden")]
    public void BuildValidatedUrl_RegularPathValues_KeepTheExpandedPath(string pathTemplate, string value, string expectedPath)
    {
        var (executor, _) = CreateExecutor();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com/api/",
            PathTemplate = pathTemplate
        };

        var url = executor.BuildValidatedUrl(endpoint, new Dictionary<string, object?> { ["jobId"] = value }, tenant: null);

        new Uri(url).AbsolutePath.ShouldBe("/api" + expectedPath);
    }

    [Fact]
    public void ThrowIfUnsafeArgumentValue_AppliesThePathCheckOnlyToPathBoundArguments()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/jobs/{jobId}/tasks",
            Parameters =
            [
                new HttpEndpointParameter("owner", HttpParameterLocation.Path, "string"),
                new HttpEndpointParameter("filter", HttpParameterLocation.Query, "string")
            ]
        };

        Should.Throw<SecurityException>(() => DeclarativeHttpDataSourceExecutor.ThrowIfUnsafeArgumentValue(endpoint, "JOBID", "a/b"));
        Should.Throw<SecurityException>(() => DeclarativeHttpDataSourceExecutor.ThrowIfUnsafeArgumentValue(endpoint, "jobId", "."));
        Should.Throw<SecurityException>(() => DeclarativeHttpDataSourceExecutor.ThrowIfUnsafeArgumentValue(endpoint, "owner", ".."));
        Should.Throw<SecurityException>(() => DeclarativeHttpDataSourceExecutor.ThrowIfUnsafeArgumentValue(endpoint, "filter", "bad\nvalue"));
        Should.NotThrow(() => DeclarativeHttpDataSourceExecutor.ThrowIfUnsafeArgumentValue(endpoint, "filter", "TCP/IP"));
        Should.NotThrow(() => DeclarativeHttpDataSourceExecutor.ThrowIfUnsafeArgumentValue(endpoint, "undeclared", "1..10"));
    }

    private static HttpEndpointDescriptor PathEndpoint() => new()
    {
        BaseUrl = "https://jobs.example.com",
        PathTemplate = "/jobs/{jobId}/tasks",
        Parameters = [new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: true)]
    };

    private static HttpEndpointDescriptor QueryEndpoint() => new()
    {
        BaseUrl = "https://jobs.example.com",
        PathTemplate = "/tasks",
        Parameters = [new HttpEndpointParameter("filter", HttpParameterLocation.Query, "string", Required: false)]
    };

    [Fact]
    public async Task ExecuteAsync_PreservesSpecCaseForQueryAndPathParams_FormatsZeroAndFalse_AndDropsReserved()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/jobs/{jobId}/tasks",
            Parameters =
            [
                new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: true),
                new HttpEndpointParameter("includeArchived", HttpParameterLocation.Query, "boolean", Required: true),
                new HttpEndpointParameter("minPriority", HttpParameterLocation.Query, "integer", Required: true)
            ]
        };

        var args = new Dictionary<string, object?>
        {
            ["jobid"] = "job-42",
            ["includearchived"] = false,
            ["minpriority"] = 0,
            ["tenant_id"] = "evil-tenant",
            ["isAdmin"] = "true",
            ["limit"] = "999999"
        };

        var rows = await executor.ExecuteAsync(CreateContext(endpoint, args));
        rows.Count.ShouldBe(1);
        var requestUri = requests.ShouldHaveSingleItem().RequestUri!.ToString();
        requestUri.ShouldStartWith("https://jobs.example.com/jobs/job-42/tasks?");
        requestUri.ShouldContain("includeArchived=false");
        requestUri.ShouldContain("minPriority=0");
        requestUri.ShouldNotContain("tenant_id=");
        requestUri.ShouldNotContain("isAdmin=");
        requestUri.ShouldNotContain("limit=");
    }

    private sealed class CapturingHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new DelegateHandler(handler));
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }
}
