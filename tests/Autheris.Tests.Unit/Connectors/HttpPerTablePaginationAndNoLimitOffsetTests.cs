namespace Autheris.Tests.Unit.Connectors;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Olap;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class HttpPerTablePaginationAndNoLimitOffsetTests
{
    private static ClaimsPrincipal CallerPrincipal()
    {
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-100"),
            new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-100"),
            new Claim("tenant_id", "tenant-a")
        ], "TestAuth");
        return PipelinePrincipals.MarkComplete(new ClaimsPrincipal(identity));
    }

    private static TableMetadata CreateHttpTable(
        HttpEndpointDescriptor endpoint,
        IReadOnlyList<string>? primaryKey = null,
        params TableColumn[] columns)
    {
        var cols = columns.Length > 0
            ? columns
            : [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "name", DataType = "varchar" }];

        return new TableMetadata
        {
            Identifier = new TableIdentifier("crm", "api", "items"),
            OwnerTenantId = "tenant-a",
            Table = new Table
            {
                SourceName = "crm",
                SchemaName = "api",
                TableName = "items",
                DataSourceType = DataSourceType.HttpDeclarative,
                IsActive = true,
                HttpEndpoint = endpoint
            },
            PrimaryKeyColumns = primaryKey ?? Array.Empty<string>(),
            Columns = cols
        };
    }

    private static (GatewayExecutionService Service, RecordingHttpClientFactory Factory) CreateGatewayExecution(
        TableMetadata table,
        Func<HttpRequestMessage, HttpResponseMessage> responder,
        RecordingLogger<DeclarativeHttpDataSourceExecutor>? logger = null)
    {
        var factory = new RecordingHttpClientFactory(responder);
        var httpExecutor = new DeclarativeHttpDataSourceExecutor(
            factory,
            (ILogger<DeclarativeHttpDataSourceExecutor>?)logger ?? NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            environment: new TestHostEnvironment("Development"));

        var repo = new InMemoryTableMetadataRepository();
        repo.UpsertTableMetadataAsync(table).GetAwaiter().GetResult();

        var gatewayOptions = new GatewayOptions { Tenancy = TenancyShape.Multi.Options() };
        var accessPoint = new FakeAccessDecisionPoint(_ =>
            TableAccessDecision.Allowed(
                table.Identifier,
                table.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear, StringComparer.OrdinalIgnoreCase),
                hasUnconstrainedColumnAllow: true));

        var service = new GatewayExecutionService(
            repo,
            new InMemoryConsentRepository(),
            new InMemoryAuditLogRepository(),
            StubConsentResolutionService.AllowUnconstrained(),
            new InMemoryConsentCacheService(),
            StubColumnMaskingProvider.Null,
            Options.Create(gatewayOptions),
            dataSourceExecutors: [httpExecutor],
            auditWriter: new InMemoryAuditWriter(),
            transportGate: AllowAllTransportGate.Instance,
            accessDecisionPoint: accessPoint);

        return (service, factory);
    }

    [Fact]
    public async Task ExecuteTableQuery_UnpagedHttpTable_DoesNotSendLimitOrOffsetUpstream()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/v1/items",
            Method = "GET",
            JsonRootPath = "data.items",
            Pagination = null
        };
        var table = CreateHttpTable(endpoint);
        var (service, factory) = CreateGatewayExecution(
            table,
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"data":{"items":[{"id":1,"name":"alpha"}]}}""", Encoding.UTF8, "application/json")
            });
        using var _ = factory;

        var (rows, _) = await service.ExecuteTableQueryAsync(
            CallerPrincipal(),
            table.Identifier,
            first: 25,
            after: 10);

        rows.Count.ShouldBe(1);
        rows[0]["name"].ShouldBe("alpha");
        factory.Requests.Count.ShouldBe(1);
        var uri = factory.Requests[0];
        uri.AbsolutePath.ShouldBe("/v1/items");
        uri.Query.ShouldBeEmpty();
    }

    [Fact]
    public async Task SampleRows_UnpagedHttpTable_DoesNotSendLimitOrOffsetUpstream()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/v1/items",
            Method = "GET",
            JsonRootPath = "data.items",
            Pagination = null
        };
        var table = CreateHttpTable(endpoint);
        var (gateway, factory) = CreateGatewayExecution(
            table,
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"data":{"items":[{"id":1,"name":"alpha"}]}}""", Encoding.UTF8, "application/json")
            });
        using var _ = factory;

        var repo = new InMemoryTableMetadataRepository();
        await repo.UpsertTableMetadataAsync(table);
        var consents = new InMemoryConsentRepository();
        consents.Add(new Consent
        {
            TableIdentifier = table.Identifier,
            TenantId = new TenantId("tenant-a"),
            Effect = ConsentEffect.Allow,
            GranteeSid = new Sid("S-1-5-21-100"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules =
            [
                new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "name", AccessLevel = ColumnAccessLevel.Clear }
            ]
        });

        var gwOptions = new GatewayOptions { Tenancy = TenancyShape.Multi.Options() };
        var catalog = new McpDatasetCatalog(
            repo,
            consents,
            gateway,
            visibilityService: CatalogVisibilityTestFactory.Create(repo, consents, gwOptions),
            options: Options.Create(gwOptions));

        var sample = await catalog.SampleRowsAsync(CallerPrincipal(), table.Identifier.ToString(), count: 5);

        sample.RowCount.ShouldBe(1);
        factory.Requests.Count.ShouldBe(1);
        factory.Requests[0].Query.ShouldBeEmpty();
    }

    [Fact]
    public async Task ExecuteTableQuery_CustomOffsetLimitParams_SendsOnlyConfiguredParamsAndNoLimitOrOffset()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/v1/records",
            Method = "GET",
            JsonRootPath = "data.records",
            Pagination = new HttpPaginationConfig(
                Strategy: HttpPaginationStrategy.OffsetLimit,
                PageParamName: "resultOffset",
                SizeParamName: "resultLimit",
                ZeroIndexedPage: false,
                DefaultPageSize: 2,
                MaxPages: 10)
        };
        var table = CreateHttpTable(endpoint);
        var (service, factory) = CreateGatewayExecution(
            table,
            req =>
            {
                var q = System.Web.HttpUtility.ParseQueryString(req.RequestUri!.Query);
                var offset = int.Parse(q["resultOffset"]!);
                var json = offset switch
                {
                    0 => """{"data":{"records":[{"id":1,"name":"one"},{"id":2,"name":"two"}]}}""",
                    2 => """{"data":{"records":[{"id":3,"name":"three"}]}}""",
                    _ => """{"data":{"records":[]}}"""
                };
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json")
                };
            });
        using var _ = factory;

        var (rows, _) = await service.ExecuteTableQueryAsync(
            CallerPrincipal(),
            table.Identifier,
            first: 50,
            after: 5,
            queryArguments: new Dictionary<string, object?> { ["limit"] = 99, ["offset"] = 77 });

        rows.Count.ShouldBe(3);
        factory.Requests.Count.ShouldBe(2);

        foreach (var reqUri in factory.Requests)
        {
            var q = System.Web.HttpUtility.ParseQueryString(reqUri.Query);
            q["resultLimit"].ShouldBe("2");
            q["resultOffset"].ShouldNotBeNull();
            q["limit"].ShouldBeNull();
            q["offset"].ShouldBeNull();
        }
        System.Web.HttpUtility.ParseQueryString(factory.Requests[0].Query)["resultOffset"].ShouldBe("0");
        System.Web.HttpUtility.ParseQueryString(factory.Requests[1].Query)["resultOffset"].ShouldBe("2");
    }

    [Fact]
    public async Task ExecutePaged_RepeatedFirstPrimaryKey_StopsImmediatelyWithWarningBeforeMaxPages()
    {
        var logger = new RecordingLogger<DeclarativeHttpDataSourceExecutor>();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/v1/orders",
            Method = "GET",
            JsonRootPath = "items",
            Pagination = new HttpPaginationConfig(
                Strategy: HttpPaginationStrategy.PageNumber,
                PageParamName: "page",
                SizeParamName: "pageSize",
                DefaultPageSize: 2,
                MaxPages: 10)
        };
        var table = CreateHttpTable(
            endpoint,
            primaryKey: ["id"],
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "ts", DataType = "string" });

        var callCount = 0;
        var (service, factory) = CreateGatewayExecution(
            table,
            _ =>
            {
                callCount++;
                // Upstream ignores page=2 and always starts at id=101 (even with different non-key fields).
                var json = $$"""{"items":[{"id":101,"ts":"t{{callCount}}"},{"id":102,"ts":"t{{callCount}}"}]}""";
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json")
                };
            },
            logger);
        using var _ = factory;

        var (rows, _) = await service.ExecuteTableQueryAsync(CallerPrincipal(), table.Identifier, first: 50, after: 0);

        callCount.ShouldBe(2); // Page 1 fetched, Page 2 detected duplicate key and terminated immediately (not 10 pages).
        rows.Count.ShouldBe(2);
        rows.Select(r => Convert.ToInt32(r["id"])).ShouldBe([101, 102]);
        logger.Entries.ShouldContain(e => e.Level == LogLevel.Warning && e.Message.Contains("repeated page", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task ExecutePaged_RepeatedFullRowWithoutPrimaryKey_StopsImmediatelyWithWarning()
    {
        var logger = new RecordingLogger<DeclarativeHttpDataSourceExecutor>();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/v1/events",
            Method = "GET",
            JsonRootPath = "data.items",
            Pagination = new HttpPaginationConfig(
                Strategy: HttpPaginationStrategy.OffsetLimit,
                PageParamName: "resultOffset",
                SizeParamName: "resultLimit",
                DefaultPageSize: 2,
                MaxPages: 8)
        };
        var table = CreateHttpTable(endpoint, primaryKey: null);

        var callCount = 0;
        var factory = new RecordingHttpClientFactory(_ =>
        {
            callCount++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"data":{"items":[{"id":1,"name":"dup"},{"id":2,"name":"dup2"}]}}""", Encoding.UTF8, "application/json")
            };
        });
        var executor = new DeclarativeHttpDataSourceExecutor(
            factory,
            logger,
            environment: new TestHostEnvironment("Development"));
        var context = new DataSourceExecutionContext(
            SourceName: "crm",
            Metadata: table,
            Principal: CallerPrincipal(),
            AccessDecision: TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            Arguments: new Dictionary<string, object?>(),
            RequestedFields: ["id", "name"]);

        var rows = await executor.ExecutePagedRequestsAsync(endpoint, context);

        callCount.ShouldBe(2);
        rows.Count.ShouldBe(2);
        logger.Entries.ShouldContain(e => e.Level == LogLevel.Warning && e.Message.Contains("repeated page", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task ExecutePaged_NextLinkSelfLoop_StopsWithWarningBeforeMakingDuplicateRequest()
    {
        var logger = new RecordingLogger<DeclarativeHttpDataSourceExecutor>();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/v1/feed",
            Method = "GET",
            JsonRootPath = "value",
            Pagination = new HttpPaginationConfig(
                Strategy: HttpPaginationStrategy.NextLinkUrl,
                NextLinkJsonPath: "@odata.nextLink",
                EnforceSameHost: true,
                MaxPages: 6)
        };
        var table = CreateHttpTable(endpoint, primaryKey: ["id"]);

        var callCount = 0;
        var factory = new RecordingHttpClientFactory(_ =>
        {
            callCount++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"@odata.nextLink":"https://api.example.com/v1/feed","value":[{"id":1,"name":"only"}]}""", Encoding.UTF8, "application/json")
            };
        });
        var executor = new DeclarativeHttpDataSourceExecutor(
            factory,
            logger,
            environment: new TestHostEnvironment("Development"));
        var context = new DataSourceExecutionContext(
            SourceName: "crm",
            Metadata: table,
            Principal: CallerPrincipal(),
            AccessDecision: TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            Arguments: new Dictionary<string, object?>(),
            RequestedFields: ["id", "name"]);

        var rows = await executor.ExecutePagedRequestsAsync(endpoint, context);

        callCount.ShouldBe(1);
        rows.Count.ShouldBe(1);
        logger.Entries.ShouldContain(e => e.Level == LogLevel.Warning && e.Message.Contains("previous request URL", StringComparison.OrdinalIgnoreCase));
    }

    [Trait("Category", "Security")]
    [Fact]
    public void BuildUrl_DropsUnconfiguredLimitAndOffsetWhileAllowingConfiguredPaginationParams()
    {
        var factory = new RecordingHttpClientFactory(_ => new HttpResponseMessage(HttpStatusCode.OK));
        var executor = new DeclarativeHttpDataSourceExecutor(
            factory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            environment: new TestHostEnvironment("Development"));

        var unpaged = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/v1/items",
            Pagination = null
        };
        var unpagedUrl = executor.BuildUrl(
            unpaged,
            new Dictionary<string, object?> { ["limit"] = 50, ["offset"] = 10, ["status"] = "open", ["tenant_id"] = "spoof" },
            tenant: new TenantId("tenant-a"));
        unpagedUrl.ShouldBe("https://api.example.com/v1/items?status=open");

        var customPaged = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.com",
            PathTemplate = "/v1/items",
            Pagination = new HttpPaginationConfig(
                Strategy: HttpPaginationStrategy.OffsetLimit,
                PageParamName: "resultOffset",
                SizeParamName: "resultLimit")
        };
        var customPagedUrl = executor.BuildUrl(
            customPaged,
            new Dictionary<string, object?> { ["limit"] = 50, ["offset"] = 10, ["resultOffset"] = 0, ["resultLimit"] = 25 },
            tenant: new TenantId("tenant-a"));
        customPagedUrl.ShouldBe("https://api.example.com/v1/items?resultOffset=0&resultLimit=25");
    }

    private sealed class RecordingHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handler) : IHttpClientFactory, IDisposable
    {
        private readonly HttpClient _client = new(new CallbackMessageHandler(handler));

        public List<Uri> Requests => ((CallbackMessageHandler)_innerField(_client)).Requests;

        public HttpClient CreateClient(string name) => _client;

        public void Dispose() => _client.Dispose();

        private static HttpMessageHandler _innerField(HttpClient client)
        {
            var field = typeof(HttpMessageInvoker).GetField("_handler", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
            return (HttpMessageHandler)field.GetValue(client)!;
        }
    }

    private sealed class CallbackMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is not null)
            {
                Requests.Add(request.RequestUri);
            }

            return Task.FromResult(handler(request));
        }
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, formatter(state, exception)));
    }
}
