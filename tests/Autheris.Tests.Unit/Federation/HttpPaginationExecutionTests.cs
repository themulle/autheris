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

        var error = await Should.ThrowAsync<HttpTableLimitExceededException>(() => executor.ExecutePagedRequestsAsync(endpoint, context));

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
            await Should.ThrowAsync<HttpTableLimitExceededException>(() => source.RecordSource.ReadBatchAsync(split, session));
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
    [InlineData("{\"items\": null, \"status\": \"ok\"}", false)]
    [InlineData("{\"error\": \"overloaded\", \"items\": []}", true)]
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

    public static TheoryData<HttpPaginationStrategy, string, bool> LastPagesWithANestedPath()
    {
        var data = new TheoryData<HttpPaginationStrategy, string, bool>();
        foreach (var strategy in new[] { HttpPaginationStrategy.PageNumber, HttpPaginationStrategy.OffsetLimit, HttpPaginationStrategy.Cursor, HttpPaginationStrategy.NextLinkUrl })
        {
            foreach (var end in new[] { "{}", "{\"data\": {}}", "{\"total\": 1, \"data\": {\"page\": 2, \"hasMore\": false}, \"next\": null}", "{\"data\": {\"items\": null}, \"next\": \"\"}", "{\"data\": {\"items\": []}, \"note\": \"end\"}",
                "{\"success\": true, \"data\": {\"items\": null}, \"links\": {}, \"meta\": {}}", "{\"status\": \"ok\", \"code\": 200, \"error\": null, \"errors\": [], \"data\": {\"error\": false, \"items\": null}}" })
            {
                data.Add(strategy, end, false);
            }

            foreach (var error in new[]
            {
                "{\"success\": false, \"error\": \"overloaded\", \"data\": {}}", "{\"error\": \"overloaded\", \"data\": {\"items\": null}}", "{\"data\": {\"message\": \"overloaded\"}}",
                "{\"error\": \"overloaded\", \"data\": {\"items\": []}}", "{\"data\": {\"ok\": false, \"items\": []}}", "{\"errors\": [\"x\"], \"data\": {\"items\": null}}",
                "{\"status\": 503, \"data\": {\"items\": []}}", "{\"code\": \"500\", \"data\": {\"items\": null}}", "{\"status\": \"Failed\", \"data\": {\"items\": []}}", "{\"fault\": {\"a\": 1}, \"data\": {\"items\": []}}",
                "{\"data\": null}", "{\"data\": \"overloaded\"}", "{\"code\": 500, \"data\": {}}", "{\"data\": {\"hasMore\": true}}", "{\"next\": \"p3\", \"data\": {}}", "[]"
            })
            {
                data.Add(strategy, error, true);
            }
        }

        return data;
    }

    /// <summary>An answer without rows ends the read only when every object around the missing rows is silent about an error.</summary>
    [Theory]
    [MemberData(nameof(LastPagesWithANestedPath))]
    public async Task LastPage_WithoutRowsInANestedPath_IsTheEndOnlyWhenNothingElseIsSaid(HttpPaginationStrategy strategy, string body, bool fails)
    {
        var requests = 0;
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/items",
            JsonRootPath = "data.items",
            Pagination = new HttpPaginationConfig { Strategy = strategy, DefaultPageSize = 1, MaxPages = 5, NextCursorJsonPath = "next", NextLinkJsonPath = "next" }
        };
        var executor = Executor(new FakeHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(++requests == 1 ? "{\"data\": {\"items\": [{\"val\": 1}]}, \"next\": \"https://api.example.com/items?c=2\"}" : body)
        }));

        if (fails)
        {
            await Should.ThrowAsync<HttpUpstreamException>(() => executor.ExecuteAsync(CreateContext(endpoint)));
        }
        else
        {
            (await executor.ExecuteAsync(CreateContext(endpoint))).ShouldHaveSingleItem();
        }

        requests.ShouldBe(2);
    }

    /// <summary>An object in place of the list is no row: without a path, and at the end of one.</summary>
    [Theory]
    [InlineData(null, "[{\"val\": 1}]", "{\"error\": \"overloaded\"}", true)]
    [InlineData(null, "[{\"val\": 1}]", "{}", false)]
    [InlineData("items", "{\"items\": [{\"val\": 1}]}", "{\"items\": {\"error\": \"overloaded\"}}", true)]
    [InlineData("items", "{\"items\": [{\"val\": 1}]}", "{\"items\": \"overloaded\"}", true)]
    public async Task LastPage_WithAnObjectInPlaceOfTheList_IsNoRow(string? path, string first, string last, bool fails)
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/items",
            JsonRootPath = path,
            Pagination = new HttpPaginationConfig { Strategy = HttpPaginationStrategy.PageNumber, DefaultPageSize = 1, MaxPages = 5 }
        };
        var executor = Executor(new FakeHttpMessageHandler(req => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(PageOf(req) == 1 ? first : last) }));

        if (fails)
        {
            await Should.ThrowAsync<HttpUpstreamException>(() => executor.ExecuteAsync(CreateContext(endpoint)));
        }
        else
        {
            (await executor.ExecuteAsync(CreateContext(endpoint))).ShouldHaveSingleItem();
        }
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, "", false)]
    [InlineData(HttpStatusCode.OK, "{}", false)]
    [InlineData(HttpStatusCode.OK, "{\"items\": [{\"val\": 2}]}", false)] // the last page again
    [InlineData(HttpStatusCode.OK, "{\"items\": [{\"val\": 3}]}", true)]
    [InlineData(HttpStatusCode.BadRequest, "", true)]
    [InlineData(HttpStatusCode.ServiceUnavailable, "", true)]
    [InlineData(HttpStatusCode.OK, "{\"error\": \"offset too large\"}", true)]
    [InlineData(HttpStatusCode.OK, "{\"error\": \"overloaded\", \"items\": []}", true)]
    [InlineData(HttpStatusCode.OK, "{\"items\": null, \"status\": \"ok\"}", false)]
    [InlineData(HttpStatusCode.OK, "not json", true)]
    public async Task PageAfterTheLimit_DecidesWhetherTheTableIsComplete(HttpStatusCode status, string body, bool pageLimit)
    {
        var executor = Executor(new FakeHttpMessageHandler(req => PageOf(req) <= 2
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($"{{\"items\": [{{\"val\": {PageOf(req)}}}]}}") }
            : new HttpResponseMessage(status) { Content = new StringContent(body) }));

        if (pageLimit)
        {
            (await Should.ThrowAsync<HttpTableLimitExceededException>(() => executor.ExecuteAsync(CreateContext(Paged(2))))).ErrorCode.ShouldBe("HTTP_PAGE_LIMIT_EXCEEDED");
        }
        else
        {
            (await executor.ExecuteAsync(CreateContext(Paged(2)))).Count.ShouldBe(2);
        }
    }

    /// <summary>404 is the end only for a source that counts pages, and only after a full page.</summary>
    [Theory]
    [InlineData(HttpPaginationStrategy.PageNumber, 2, false)]
    [InlineData(HttpPaginationStrategy.OffsetLimit, 3, false)]
    [InlineData(HttpPaginationStrategy.PageNumber, 1, true)]
    [InlineData(HttpPaginationStrategy.Cursor, 2, true)]
    [InlineData(HttpPaginationStrategy.NextLinkUrl, 2, true)]
    public async Task NotFound_OnALaterPage_EndsAReadThatCountsPages(HttpPaginationStrategy strategy, int missingPage, bool fails)
    {
        var requests = 0;
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/items",
            JsonRootPath = "items",
            Pagination = new HttpPaginationConfig { Strategy = strategy, DefaultPageSize = 1, MaxPages = 9, NextCursorJsonPath = "next", NextLinkJsonPath = "next" }
        };
        var executor = Executor(new FakeHttpMessageHandler(_ => ++requests < missingPage
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($"{{\"items\": [{{\"val\": {requests}}}], \"next\": \"https://api.example.com/items?c={requests}\"}}") }
            : new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent(string.Empty) }));

        if (fails)
        {
            (await Should.ThrowAsync<HttpUpstreamException>(() => executor.ExecuteAsync(CreateContext(endpoint)))).UpstreamStatus.ShouldBe(404);
        }
        else
        {
            (await executor.ExecuteAsync(CreateContext(endpoint))).Count.ShouldBe(missingPage - 1);
        }

        requests.ShouldBe(missingPage);
    }

    [Fact]
    public async Task MoreRowsThanMaxStagedRows_NameTheSetting()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/items",
            JsonRootPath = "items",
            Pagination = new HttpPaginationConfig { Strategy = HttpPaginationStrategy.PageNumber, DefaultPageSize = 1, MaxPages = 9, MaxStagedRows = 2 }
        };
        var executor = Executor(new FakeHttpMessageHandler(req => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($"{{\"items\": [{{\"val\": {PageOf(req)}}}]}}") }));

        var error = await Should.ThrowAsync<HttpTableLimitExceededException>(() => executor.ExecuteAsync(CreateContext(endpoint)));

        error.ErrorCode.ShouldBe("HTTP_STAGING_LIMIT_EXCEEDED");
        error.Hint.ShouldStartWith("Raise maxStagedRows in the pagination settings of the table '");
        error.Hint.ShouldEndWith("(maxStagedRows 2).");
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

        await Should.ThrowAsync<HttpTableLimitExceededException>(() => executor.ExecuteAsync(CreateContext(endpoint)));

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

        (await Should.ThrowAsync<HttpTableLimitExceededException>(() => executor.ExecutePagedRequestsAsync(endpoint, context))).Message.ShouldContain("(maxStagedBytes 50)");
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
