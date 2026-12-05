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
    public async Task ExecuteAsync_TraversalOrControlCharactersInPathOrQueryArgs_ThrowsSecurityException_WithZeroRequests(string malicious)
    {
        var (executor, requests) = CreateExecutor();

        var pathEndpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/jobs/{jobId}/tasks",
            Parameters = [new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: true)]
        };
        await Should.ThrowAsync<SecurityException>(() =>
            executor.ExecuteAsync(CreateContext(pathEndpoint, new Dictionary<string, object?> { ["jobId"] = malicious })));

        var queryEndpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/tasks",
            Parameters = [new HttpEndpointParameter("filter", HttpParameterLocation.Query, "string", Required: false)]
        };
        await Should.ThrowAsync<SecurityException>(() =>
            executor.ExecuteAsync(CreateContext(queryEndpoint, new Dictionary<string, object?> { ["filter"] = malicious })));

        requests.ShouldBeEmpty();
    }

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
