namespace Autheris.Tests.Unit.Security.SingleDomain;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Federation.Services;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;
using DomainTable = Autheris.Domain.Model.Table;

/// <summary>
/// Outbound requests never carry a tenant header: the federation context propagation forwards subject, roles and correlation only, and
/// the declarative HTTP executor keeps stripping the tenant selector headers from configured header forwarding.
/// </summary>
[Trait("Category", "Security")]
public sealed class OutboundTenantHeaderSecurityTests
{
    private const string TenantValue = "contoso-tenant-value";

    [Fact]
    [Trait("Category", "Security")]
    public async Task Federation_DoesNotForwardTenantHeader()
    {
        typeof(FederationOptions).GetProperties().ShouldNotContain(p => p.Name.Contains("Tenant", StringComparison.OrdinalIgnoreCase));

        var options = new GatewayOptions
        {
            Federation = new FederationOptions { EnableZeroTrustContextForwarding = true, SignContextHeaders = false },
        };
        var service = new SubgraphContextPropagationService(
            Microsoft.Extensions.Options.Options.Create(options),
            NullLogger<SubgraphContextPropagationService>.Instance,
            new TestHostEnvironment("Production"));
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [
                IdentityClaimIssuers.CreatePrimarySidClaim("S-1-5-21-1851-12-12-1001"),
                new Claim(ClaimTypes.Role, "Consumer"),
                new Claim("tid", TenantValue),
                new Claim("tenant_id", TenantValue),
                new Claim("http://schemas.microsoft.com/identity/claims/tenantid", TenantValue),
            ],
            "Bearer"));
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://subgraph.example.com/graphql")
        {
            Content = new StringContent("{\"query\":\"{ a }\"}", Encoding.UTF8, "application/json"),
        };

        await service.ApplySecurityHeadersAsync(request, "orders", principal);

        request.Headers.Contains(options.Federation.SubjectHeaderName).ShouldBeTrue("precondition: the context is forwarded");
        foreach (var header in request.Headers)
        {
            header.Key.Contains("tenant", StringComparison.OrdinalIgnoreCase).ShouldBeFalse(header.Key);
            foreach (var value in header.Value)
            {
                value.ShouldNotContain(TenantValue);
            }
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeclarativeHttp_StripsTenantHeaders()
    {
        var requests = new List<HttpRequestMessage>();
        var executor = CreateExecutor(requests);
        var descriptor = new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.crm.example.com",
            PathTemplate = "/v1/customers",
            ForwardHeaders = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["X-Tenant-ID"] = "X-Tenant-ID",
                ["X-Tenant-Id"] = "X-Caller-Tenant",
                ["X-Downstream-Scope"] = "X-Tenant-ID",
                ["X-Request-Source"] = "X-Request-Source",
            },
        };
        var metadata = Metadata(descriptor);
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1851-12-12-1002"),
                new Claim("tid", TenantValue),
                new Claim("tenant_id", TenantValue),
            ],
            "Test"));
        var inboundHeaders = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-Tenant-ID"] = [TenantValue],
            ["X-Caller-Tenant"] = [TenantValue],
            ["X-Request-Source"] = ["portal"],
        };

        await executor.ExecuteAsync(new DataSourceExecutionContext(
            SourceName: "crm",
            Metadata: metadata,
            Principal: principal,
            AccessDecision: TableAccessDecision.Allowed(metadata.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            Arguments: new Dictionary<string, object?>(),
            RequestedFields: ["id", "name"],
            RequestHeaders: inboundHeaders));

        requests.Count.ShouldBe(1);
        var sent = requests[0];
        sent.Headers.GetValues("X-Request-Source").Single().ShouldBe("portal", "precondition: configured forwarding works");
        sent.Headers.Contains("X-Downstream-Scope").ShouldBeFalse("a tenant selector is never a forwarding source");
        foreach (var header in sent.Headers)
        {
            header.Key.StartsWith("X-Tenant", StringComparison.OrdinalIgnoreCase).ShouldBeFalse(header.Key);
            foreach (var value in header.Value)
            {
                value.ShouldNotContain(TenantValue);
            }
        }

        sent.RequestUri.ShouldNotBeNull();
        sent.RequestUri.Query.ShouldNotContain(TenantValue);
    }

    private static DeclarativeHttpDataSourceExecutor CreateExecutor(List<HttpRequestMessage> requests)
    {
        var handler = new RecordingHandler(requests);
        var factory = Substitute.For<IHttpClientFactory>();
        factory.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(handler, disposeHandler: false));
        return new DeclarativeHttpDataSourceExecutor(
            factory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            environment: new TestHostEnvironment("Development"));
    }

    private static TableMetadata Metadata(HttpEndpointDescriptor descriptor) => new()
    {
        Identifier = new TableIdentifier("crm", "public", "customers"),
        Table = new DomainTable
        {
            SourceName = "crm",
            SchemaName = "public",
            TableName = "customers",
            DataSourceType = DataSourceType.HttpDeclarative,
            HttpEndpoint = descriptor,
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "name", DataType = "varchar" },
        ],
    };

    private sealed class RecordingHandler(List<HttpRequestMessage> requests) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            lock (requests)
            {
                requests.Add(request);
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("[]", Encoding.UTF8, "application/json"),
            });
        }
    }
}
