namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class HttpPaginationExecutionTests
{
    private readonly IHttpClientFactory _httpClientFactory = Substitute.For<IHttpClientFactory>();
    private readonly IKeyVaultSecretProvider _secretProvider = Substitute.For<IKeyVaultSecretProvider>();
    private readonly IHostEnvironment _environment = Substitute.For<IHostEnvironment>();

    public HttpPaginationExecutionTests()
    {
        _environment.EnvironmentName.Returns("Development");
    }

    private static DataSourceExecutionContext CreateContext(HttpEndpointDescriptor endpoint)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, "user-1"),
            new("tenant_id", "tenant-1")
        };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));

        var table = new Table
        {
            SourceName = "crm",
            SchemaName = "dbo",
            TableName = "customers",
            DataSourceType = DataSourceType.HttpDeclarative,
            HttpEndpoint = endpoint
        };

        var metadata = new TableMetadata
        {
            Identifier = new TableIdentifier("crm", "dbo", "customers"),
            Table = table
        };

        var decision = TableAccessDecision.Allowed(
            metadata.Identifier,
            new Dictionary<string, ColumnAccessLevel>(),
            rowFilterSql: null,
            hasUnconstrainedColumnAllow: true);

        return new DataSourceExecutionContext(
            SourceName: "crm",
            Metadata: metadata,
            Principal: principal,
            AccessDecision: decision,
            Arguments: new Dictionary<string, object?>(),
            RequestedFields: ["id", "name"]);
    }

    [Fact]
    public async Task ExecutePaged_OffsetLimit_FetchesAllPagesUntilExhausted()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/items",
            JsonRootPath = "items",
            Pagination = new HttpPaginationConfig
            {
                Strategy = HttpPaginationStrategy.OffsetLimit,
                PageParamName = "offset",
                SizeParamName = "limit",
                DefaultPageSize = 2,
                MaxPages = 10
            }
        };

        var context = CreateContext(endpoint);

        var fakeHandler = new FakeHttpMessageHandler(req =>
        {
            var uri = req.RequestUri!.ToString();
            if (uri.Contains("offset=0"))
            {
                var json = "{\"items\": [{\"id\": 1}, {\"id\": 2}]}";
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
            }
            if (uri.Contains("offset=2"))
            {
                var json = "{\"items\": [{\"id\": 3}]}";
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"items\": []}") };
        });

        var client = new HttpClient(fakeHandler);
        _httpClientFactory.CreateClient("DeclarativeHttp").Returns(client);

        var executor = new DeclarativeHttpDataSourceExecutor(
            _httpClientFactory, NullLogger<DeclarativeHttpDataSourceExecutor>.Instance, _secretProvider, _environment);

        var results = await executor.ExecutePagedRequestsAsync(endpoint, context);

        results.Count.ShouldBe(3);
    }

    [Fact]
    public async Task ExecutePaged_NextLink_FollowsLinksCorrectly()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/users",
            JsonRootPath = "value",
            Pagination = new HttpPaginationConfig
            {
                Strategy = HttpPaginationStrategy.NextLinkUrl,
                NextLinkJsonPath = "@odata.nextLink",
                MaxPages = 5
            }
        };

        var context = CreateContext(endpoint);

        var fakeHandler = new FakeHttpMessageHandler(req =>
        {
            var uri = req.RequestUri!.ToString();
            if (!uri.Contains("page=2"))
            {
                var json = "{\"@odata.nextLink\": \"https://api.example.com/users?page=2\", \"value\": [{\"id\": 101}]}";
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
            }
            else
            {
                var json = "{\"value\": [{\"id\": 102}]}";
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
            }
        });

        var client = new HttpClient(fakeHandler);
        _httpClientFactory.CreateClient("DeclarativeHttp").Returns(client);

        var executor = new DeclarativeHttpDataSourceExecutor(
            _httpClientFactory, NullLogger<DeclarativeHttpDataSourceExecutor>.Instance, _secretProvider, _environment);

        var results = await executor.ExecutePagedRequestsAsync(endpoint, context);

        results.Count.ShouldBe(2);
    }

    [Fact]
    public async Task ExecutePaged_NextLinkPointingToExternalDomain_ThrowsSecurityException()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/users",
            JsonRootPath = "value",
            Pagination = new HttpPaginationConfig
            {
                Strategy = HttpPaginationStrategy.NextLinkUrl,
                NextLinkJsonPath = "@odata.nextLink",
                EnforceSameHost = true
            }
        };

        var context = CreateContext(endpoint);

        var fakeHandler = new FakeHttpMessageHandler(req =>
        {
            var json = "{\"@odata.nextLink\": \"https://evil-attacker.com/leak\", \"value\": [{\"id\": 1}]}";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
        });

        var client = new HttpClient(fakeHandler);
        _httpClientFactory.CreateClient("DeclarativeHttp").Returns(client);

        var executor = new DeclarativeHttpDataSourceExecutor(
            _httpClientFactory, NullLogger<DeclarativeHttpDataSourceExecutor>.Instance, _secretProvider, _environment);

        await Should.ThrowAsync<SecurityException>(() => executor.ExecutePagedRequestsAsync(endpoint, context));
    }

    [Fact]
    public async Task ExecutePaged_ExceedsMaxPages_StopsAtConfiguredLimitAndFails()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/infinite",
            JsonRootPath = "items",
            Pagination = new HttpPaginationConfig
            {
                Strategy = HttpPaginationStrategy.PageNumber,
                DefaultPageSize = 1,
                MaxPages = 3
            }
        };

        var context = CreateContext(endpoint);

        var requests = 0;
        var fakeHandler = new FakeHttpMessageHandler(req =>
        {
            requests++;
            var query = System.Web.HttpUtility.ParseQueryString(req.RequestUri!.Query);
            var page = query["page"] ?? "1";
            var json = $"{{\"items\": [{{\"val\": {page}}}]}}";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
        });

        var client = new HttpClient(fakeHandler);
        _httpClientFactory.CreateClient("DeclarativeHttp").Returns(client);

        var executor = new DeclarativeHttpDataSourceExecutor(
            _httpClientFactory, NullLogger<DeclarativeHttpDataSourceExecutor>.Instance, _secretProvider, _environment);

        var error = await Should.ThrowAsync<HttpPageLimitExceededException>(() => executor.ExecutePagedRequestsAsync(endpoint, context));

        error.ErrorCode.ShouldBe("HTTP_PAGE_LIMIT_EXCEEDED");
        error.Message.ShouldContain($"'{context.Metadata.Identifier}'");
        error.Message.ShouldContain("maxPages 3, defaultPageSize 1");
        requests.ShouldBe(4, "the page after the limit shows that rows are missing");
    }

    private DeclarativeHttpDataSourceExecutor Executor(HttpMessageHandler handler)
    {
        _httpClientFactory.CreateClient("DeclarativeHttp").Returns(new HttpClient(handler));
        return new DeclarativeHttpDataSourceExecutor(_httpClientFactory, NullLogger<DeclarativeHttpDataSourceExecutor>.Instance, _secretProvider, _environment);
    }

    private static HttpEndpointDescriptor Paged(int maxPages, TimeSpan? timeout = null) => new()
    {
        BaseUrl = "https://api.example.com",
        PathTemplate = "/items",
        JsonRootPath = "items",
        Timeout = timeout ?? TimeSpan.FromSeconds(30),
        Pagination = new HttpPaginationConfig { Strategy = HttpPaginationStrategy.PageNumber, DefaultPageSize = 1, MaxPages = maxPages }
    };

    private static int PageOf(HttpRequestMessage request) =>
        int.Parse(System.Web.HttpUtility.ParseQueryString(request.RequestUri!.Query)["page"]!, System.Globalization.CultureInfo.InvariantCulture);

    [Theory]
    [InlineData(2, true)]
    [InlineData(3, false)] // exactly maxPages full pages: the next one is empty
    [InlineData(4, false)]
    public async Task StagingRead_OfATableLongerThanThePageLimit_Fails(int maxPages, bool fails)
    {
        // The connector of federated statements and OLAP staging: a count or an anti-join over a prefix would be wrong without a hint.
        var context = CreateContext(Paged(maxPages));
        var executor = Executor(new FakeHttpMessageHandler(req =>
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(PageOf(req) <= 3 ? $"{{\"items\": [{{\"val\": {PageOf(req)}}}]}}" : "{\"items\": []}") }));
        var session = new Autheris.Domain.Connectors.ConnectorSessionContext(context.Principal, context.AccessDecision, ["val"], context.Arguments);
        session.Items["TableMetadata"] = context.Metadata;
        var source = new Autheris.Application.DataSources.Connectors.Adapters.LegacyDataSourceExecutorAdapter(executor, "crm");
        var split = Autheris.Domain.Connectors.ConnectorSplit.Default("split");

        if (fails)
        {
            await Should.ThrowAsync<HttpPageLimitExceededException>(() => source.RecordSource.ReadBatchAsync(split, session));
        }
        else
        {
            (await source.RecordSource.ReadBatchAsync(split, session)).Count.ShouldBe(3);
        }
    }

    [Theory]
    [InlineData("{\"error\": \"internal\"}", true)]
    [InlineData("{\"total\": 1, \"message\": \"overloaded\"}", true)]
    [InlineData("{\"success\": false}", true)]
    [InlineData("{}", false)]
    [InlineData("{\"total\": 1, \"page\": 2, \"limit\": null}", false)]
    [InlineData("{\"items\": []}", false)]
    [InlineData("{\"items\": null}", false)]
    public async Task LaterPage_WithoutTheRowsElement_IsAnUpstreamFailure(string body, bool fails)
    {
        var context = CreateContext(Paged(5));
        var executor = Executor(new FakeHttpMessageHandler(req =>
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(PageOf(req) == 1 ? "{\"items\": [{\"val\": 1}]}" : body) }));

        if (fails)
        {
            await Should.ThrowAsync<HttpUpstreamException>(() => executor.ExecuteAsync(context));
        }
        else
        {
            (await executor.ExecuteAsync(context)).ShouldHaveSingleItem();
        }
    }

    [Fact]
    public async Task DeclaredTimeout_EndsAPageThatDoesNotAnswer()
    {
        var context = CreateContext(Paged(5, TimeSpan.FromMilliseconds(100)));
        var executor = Executor(new HangingFromPageTwoHandler());

        (await Should.ThrowAsync<HttpUpstreamException>(() => executor.ExecuteAsync(context).WaitAsync(TimeSpan.FromSeconds(20)))).UpstreamStatus.ShouldBe(504);
    }

    /// <summary>The value every table has when nothing was declared does not limit the pages; there the limit of the HTTP client applies.</summary>
    [Theory]
    [InlineData(10, null)]
    [InlineData(0, null)]
    [InlineData(12, 12)]
    [InlineData(5, 5)]
    public void PageTimeout_IsOnlyADeclaredOne(int seconds, int? expected)
    {
        new HttpEndpointDescriptor().Timeout.ShouldBe(HttpEndpointDescriptor.DefaultTimeout);

        DeclarativeHttpDataSourceExecutor.DeclaredPageTimeout(Paged(5, TimeSpan.FromSeconds(seconds)))
            .ShouldBe(expected is { } limit ? TimeSpan.FromSeconds(limit) : null);
    }

    [Fact]
    public async Task PageLimit_WithANextLink_FailsWithoutAnotherRequest()
    {
        var requests = 0;
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/items",
            JsonRootPath = "items",
            Pagination = new HttpPaginationConfig { Strategy = HttpPaginationStrategy.NextLinkUrl, NextLinkJsonPath = "next", MaxPages = 2 }
        };
        var executor = Executor(new FakeHttpMessageHandler(_ =>
        {
            requests++;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($"{{\"items\": [{{\"val\": {requests}}}], \"next\": \"https://api.example.com/items?c={requests}\"}}") };
        }));

        await Should.ThrowAsync<HttpPageLimitExceededException>(() => executor.ExecuteAsync(CreateContext(endpoint)));

        requests.ShouldBe(2);
    }

    [Fact]
    public async Task ExecutePaged_PayloadExceedsByteLimit_AbortsWithBudgetExceeded()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/huge",
            JsonRootPath = "items",
            Pagination = new HttpPaginationConfig
            {
                Strategy = HttpPaginationStrategy.PageNumber,
                MaxStagedBytes = 50 // Tiny quota for test
            }
        };

        var context = CreateContext(endpoint);

        var fakeHandler = new FakeHttpMessageHandler(req =>
        {
            var json = "{\"items\": [{\"id\": 1, \"data\": \"this string is definitely longer than 50 bytes in json payload\"}]}";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
        });

        var client = new HttpClient(fakeHandler);
        _httpClientFactory.CreateClient("DeclarativeHttp").Returns(client);

        var executor = new DeclarativeHttpDataSourceExecutor(
            _httpClientFactory, NullLogger<DeclarativeHttpDataSourceExecutor>.Instance, _secretProvider, _environment);

        await Should.ThrowAsync<ConnectorRowLimitExceededException>(() => executor.ExecutePagedRequestsAsync(endpoint, context));
    }

    private sealed class FakeHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;

        public FakeHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler)
        {
            _handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(_handler(request));
        }
    }

    private sealed class HangingFromPageTwoHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (PageOf(request) > 1)
            {
                await new TaskCompletionSource().Task.WaitAsync(cancellationToken);
            }

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"items\": [{\"val\": 1}]}") };
        }
    }
}
