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
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>
/// #1924: wire names (<c>devices[]</c>), repeated values, fixed query parameters, the stable upstream error and Basic authentication of
/// the declarative HTTP executor.
/// </summary>
[Trait("Category", "Security")]
public sealed class DeclarativeHttpIssue1924Tests
{
    private const string SecretRef = "datasource:jobs:basic-cred";

    [Fact]
    public async Task BracketWireName_SendsLiteralBrackets_AndPercentEncodesValue()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = Endpoint(new HttpEndpointParameter("devices", HttpParameterLocation.Query, Required: true, WireName: "devices[]"));

        await executor.ExecuteAsync(Context(endpoint, new Dictionary<string, object?> { ["devices"] = "SN 1&x=2" }));

        var uri = requests.ShouldHaveSingleItem().RequestUri!.OriginalString;
        uri.ShouldBe("https://jobs.example.com/api.php?devices[]=SN%201%26x%3D2");
    }

    [Fact]
    public async Task LegacyBracketName_IsNormalized_InsteadOfDroppedSilently()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = Endpoint(new HttpEndpointParameter("devices[]", HttpParameterLocation.Query, Required: true));

        await executor.ExecuteAsync(Context(endpoint, new Dictionary<string, object?> { ["devices"] = "A1" }));

        requests.ShouldHaveSingleItem().RequestUri!.OriginalString.ShouldEndWith("?devices[]=A1");
    }

    [Fact]
    public async Task RequiredParameterWithUnsendableName_FailsBeforeAnyRequest()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = Endpoint(new HttpEndpointParameter("devices", HttpParameterLocation.Query, Required: true, WireName: "dev ices"));

        var ex = await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() =>
            executor.ExecuteAsync(Context(endpoint, new Dictionary<string, object?> { ["devices"] = "A1" })));

        ex.ErrorCode.ShouldBe(HttpEndpointErrorCodes.RequiredArgumentMissing);
        requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task RepeatableParameter_SendsEachValue()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = Endpoint(new HttpEndpointParameter("devices", HttpParameterLocation.Query, Required: true, WireName: "devices[]"));

        await executor.ExecuteAsync(Context(endpoint, new Dictionary<string, object?> { ["devices"] = new object[] { "a", "b" } }));

        requests.ShouldHaveSingleItem().RequestUri!.OriginalString.ShouldEndWith("?devices[]=a&devices[]=b");
    }

    [Fact]
    public async Task RepeatableParameter_AboveTheBound_IsRejectedWithoutRequest()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = Endpoint(new HttpEndpointParameter("ids", HttpParameterLocation.Query, Type: "array"));
        var values = Enumerable.Range(0, HttpEndpointParameterRules.MaxRepeatedValues + 1).Select(i => (object)i.ToString()).ToArray();

        await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            executor.ExecuteAsync(Context(endpoint, new Dictionary<string, object?> { ["ids"] = values })));

        requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task RepeatableParameter_ControlCharacterInAnyValue_IsRejected()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = Endpoint(new HttpEndpointParameter("ids", HttpParameterLocation.Query, Type: "array"));

        await Should.ThrowAsync<SecurityException>(() =>
            executor.ExecuteAsync(Context(endpoint, new Dictionary<string, object?> { ["ids"] = new object[] { "ok", "bad\r\nX: 1" } })));

        requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task ScalarParameter_StillRejectsAList()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = Endpoint(new HttpEndpointParameter("status", HttpParameterLocation.Query, Required: true));

        await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() =>
            executor.ExecuteAsync(Context(endpoint, new Dictionary<string, object?> { ["status"] = new object[] { "a", "b" } })));

        requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task FixedParameter_IsAlwaysSent_AndCannotBeOverriddenByTheCaller()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = Endpoint(
            new HttpEndpointParameter("action", HttpParameterLocation.Query, FixedValue: "getLicense"),
            new HttpEndpointParameter("devices", HttpParameterLocation.Query, Required: true, WireName: "devices[]"));

        await executor.ExecuteAsync(Context(endpoint, new Dictionary<string, object?>
        {
            ["action"] = "deleteEverything",
            ["devices"] = "A1"
        }));

        var uri = requests.ShouldHaveSingleItem().RequestUri!.OriginalString;
        uri.ShouldBe("https://jobs.example.com/api.php?action=getLicense&devices[]=A1");
        uri.ShouldNotContain("deleteEverything");
    }

    [Fact]
    public async Task FixedParameter_WithReservedName_FailsClosed()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = Endpoint(new HttpEndpointParameter("tenant_id", HttpParameterLocation.Query, FixedValue: "other-tenant"));

        await Should.ThrowAsync<SecurityException>(() => executor.ExecuteAsync(Context(endpoint)));

        requests.ShouldBeEmpty();
    }

    [Fact]
    public void FixedParameter_IsNeverACallerArgument()
    {
        var endpoint = Endpoint(
            new HttpEndpointParameter("action", HttpParameterLocation.Query, FixedValue: "getLicense"),
            new HttpEndpointParameter("devices[]", HttpParameterLocation.Query, Required: true));

        var effective = HttpEndpointParameterRules.ResolveEffectiveParameters(endpoint);

        effective.Select(p => p.Name).ShouldBe(["devices"]);
        effective[0].WireName.ShouldBe("devices[]");
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task UpstreamFailure_IsStableCode_WithStatusOnly(HttpStatusCode status)
    {
        var (executor, _) = CreateExecutor(_ => new HttpResponseMessage(status)
        {
            Content = new StringContent("secret-upstream-detail token=abc", Encoding.UTF8, "text/plain")
        });
        var endpoint = Endpoint(new HttpEndpointParameter("devices", HttpParameterLocation.Query, Required: true));

        var ex = await Should.ThrowAsync<HttpUpstreamException>(() =>
            executor.ExecuteAsync(Context(endpoint, new Dictionary<string, object?> { ["devices"] = "A1" })));

        ex.UpstreamStatus.ShouldBe((int)status);
        ex.StatusCode.ShouldBe(status);
        ex.Message.ShouldBe(HttpUpstreamException.FixedMessage((int)status));
        ex.Message.ShouldNotContain("secret-upstream-detail");
        ex.Message.ShouldNotContain("jobs.example.com");
        ex.Message.ShouldNotContain("A1");
    }

    [Fact]
    public async Task BasicAuth_WithUsername_SendsEncodedCredential()
    {
        var (executor, requests) = CreateExecutor(secret: "p@ss:word");
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/api.php",
            AuthMode = HttpAuthMode.Basic,
            ApiKeySecretName = SecretRef,
            BasicUsername = "svc"
        };

        await executor.ExecuteAsync(Context(endpoint));

        var auth = requests.ShouldHaveSingleItem().Headers.Authorization.ShouldNotBeNull();
        auth.Scheme.ShouldBe("Basic");
        Encoding.UTF8.GetString(Convert.FromBase64String(auth.Parameter!)).ShouldBe("svc:p@ss:word");
    }

    [Fact]
    public async Task BasicAuth_WithoutUsername_UsesUserPasswordSecret()
    {
        var (executor, requests) = CreateExecutor(secret: "svc:pw\n");
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/api.php",
            AuthMode = HttpAuthMode.Basic,
            ApiKeySecretName = SecretRef
        };

        await executor.ExecuteAsync(Context(endpoint));

        var auth = requests.ShouldHaveSingleItem().Headers.Authorization.ShouldNotBeNull();
        Encoding.UTF8.GetString(Convert.FromBase64String(auth.Parameter!)).ShouldBe("svc:pw");
    }

    [Fact]
    public async Task BasicAuth_MalformedSecret_FailsClosed_WithoutEchoingIt()
    {
        var (executor, requests) = CreateExecutor(secret: "no-separator-secret");
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/api.php",
            AuthMode = HttpAuthMode.Basic,
            ApiKeySecretName = SecretRef
        };

        var ex = await Should.ThrowAsync<SecurityException>(() => executor.ExecuteAsync(Context(endpoint)));

        ex.Message.ShouldNotContain("no-separator-secret");
        requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task BasicAuth_SecretReferenceOfAnotherDomain_IsRefused()
    {
        var (executor, requests) = CreateExecutor(secret: "svc:pw");
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com",
            PathTemplate = "/api.php",
            AuthMode = HttpAuthMode.Basic,
            ApiKeySecretName = "datasource:other:basic-cred"
        };

        await Should.ThrowAsync<SecurityException>(() => executor.ExecuteAsync(Context(endpoint)));

        requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("svc", "", false)]
    [InlineData("s:vc", "pw", false)]
    [InlineData("svc\n", "pw", false)]
    [InlineData(null, ":pw", false)]
    [InlineData(null, "svc:pw", true)]
    [InlineData("svc", "pw", true)]
    public void BasicCredential_ValidatesUserAndSecret(string? user, string secret, bool valid)
    {
        if (valid)
        {
            HttpBasicCredential.Encode(user, secret).ShouldNotBeNullOrEmpty();
        }
        else
        {
            var ex = Should.Throw<SecurityException>(() => HttpBasicCredential.Encode(user, secret));
            if (secret.Length > 0)
            {
                ex.Message.ShouldNotContain(secret);
            }
        }
    }

    [Fact]
    public async Task BasePath_OfBaseUrl_IsKept()
    {
        var (executor, requests) = CreateExecutor();
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://jobs.example.com/app/prefix",
            PathTemplate = "/api.php",
            Parameters = [new HttpEndpointParameter("action", HttpParameterLocation.Query, FixedValue: "list")]
        };

        await executor.ExecuteAsync(Context(endpoint));

        requests.ShouldHaveSingleItem().RequestUri!.OriginalString.ShouldBe("https://jobs.example.com/app/prefix/api.php?action=list");
    }

    private static HttpEndpointDescriptor Endpoint(params HttpEndpointParameter[] parameters) => new()
    {
        BaseUrl = "https://jobs.example.com",
        PathTemplate = "/api.php",
        CompleteResponse = true,
        Parameters = parameters
    };

    private static (DeclarativeHttpDataSourceExecutor Executor, List<HttpRequestMessage> Requests) CreateExecutor(
        Func<HttpRequestMessage, HttpResponseMessage>? respond = null,
        string? secret = null)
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
            secretProvider: secret is null ? null : new FixedSecretProvider(secret),
            environment: new TestHostEnvironment("Development"));
        return (executor, requests);
    }

    private static DataSourceExecutionContext Context(
        HttpEndpointDescriptor endpoint,
        IReadOnlyDictionary<string, object?>? arguments = null)
    {
        var tableId = new TableIdentifier("jobs", "api", "lookup");
        var meta = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table
            {
                SourceName = "jobs",
                SchemaName = "api",
                TableName = "lookup",
                DataSourceType = DataSourceType.HttpDeclarative,
                IsActive = true,
                HttpEndpoint = endpoint
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
        };

        var decision = TableAccessDecision.Allowed(
            tableId,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["id"] = ColumnAccessLevel.Clear },
            hasUnconstrainedColumnAllow: true);

        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER")], "TestAuth"));
        return new DataSourceExecutionContext(
            SourceName: "jobs",
            Metadata: meta,
            Principal: principal,
            AccessDecision: decision,
            Arguments: arguments ?? new Dictionary<string, object?>(),
            RequestedFields: ["id"]);
    }

    private sealed class FixedSecretProvider(string secret) : IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretRef) => Encoding.UTF8.GetBytes(secret);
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
