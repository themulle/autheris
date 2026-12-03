using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Connectors;

public sealed class HttpOAuth2ClientCredentialsTests
{
    private const string SecretRef = "datasource:ext:tenant-a:orders:oauth2";
    private const string ClientSecretValue = "super-secret-oauth-client-value-9988";
    private const string UpstreamBaseUrl = "https://api.partner.example";
    private const string TokenUrl = "https://idp.partner.example/oauth2/token";

    private static GatewayOptions OptionsAllowingTokenHost(params string[] hosts) => new()
    {
        Egress = new OutboundEgressOptions
        {
            TrustedInternalHosts = [.. hosts],
            TrustedIntegrations = [EgressIntegrations.OAuth2TokenEndpoints]
        }
    };

    private static HttpEndpointDescriptor CreateOAuth2Descriptor(
        string tokenUrl = TokenUrl,
        string baseUrl = UpstreamBaseUrl,
        string clientId = "gateway-client",
        string? scope = "orders.read",
        string? secretRef = SecretRef,
        HttpOAuth2ClientAuthMethod authMethod = HttpOAuth2ClientAuthMethod.ClientSecretBasic,
        int expirySkewSeconds = 60) => new()
    {
        Id = Guid.Parse("11111111-2222-3333-4444-555555555555"),
        Name = "orders-api",
        BaseUrl = baseUrl,
        PathTemplate = "/v1/orders",
        Method = "GET",
        AuthMode = HttpAuthMode.OAuth2ClientCredentials,
        ApiKeyHeaderName = "Authorization",
        ApiKeySecretName = secretRef,
        OAuth2 = new HttpOAuth2Config(tokenUrl, clientId, scope, authMethod, expirySkewSeconds)
    };

    private static DataSourceExecutionContext CreateContext(HttpEndpointDescriptor descriptor, string tenantId = "tenant-a")
    {
        var metadata = new TableMetadata
        {
            Identifier = new TableIdentifier("ext", "api", "orders"),
            Table = new Table
            {
                SourceName = "ext",
                SchemaName = "api",
                TableName = "orders",
                DataSourceType = DataSourceType.HttpDeclarative,
                HttpEndpoint = descriptor
            }
        };

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("sid", "S-1-5-21-1000"),
            new Claim("tid", tenantId)
        ], "TestAuth"));

        return new DataSourceExecutionContext(
            "ext",
            metadata,
            principal,
            TableAccessDecision.Allowed(metadata.Identifier, new Dictionary<string, ColumnAccessLevel>()),
            new Dictionary<string, object?>(),
            ["id", "total"],
            null,
            0,
            100,
            new TenantId(tenantId));
    }

    [Fact]
    public async Task Executor_AcquiresOAuth2Token_SendsBearerHeader_AndCachesAcrossReads()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        int tokenCalls = 0;
        string? capturedAuthHeader = null;
        string? capturedTokenAuth = null;
        string? capturedTokenBody = null;

        var tokenHandler = new StubHttpMessageHandler(async (req, ct) =>
        {
            Interlocked.Increment(ref tokenCalls);
            capturedTokenAuth = req.Headers.Authorization?.ToString();
            capturedTokenBody = await req.Content!.ReadAsStringAsync(ct);
            return JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-fresh-1","expires_in":300,"token_type":"Bearer"}""");
        });

        var apiHandler = new StubHttpMessageHandler((req, _) =>
        {
            capturedAuthHeader = req.Headers.Authorization?.ToString();
            return Task.FromResult(JsonResponse(HttpStatusCode.OK, """[{"id":"1","total":42}]"""));
        });

        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler,
            [DeclarativeHttpDataSourceExecutor.HttpClientName] = apiHandler
        });

        using var tokenProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OptionsAllowingTokenHost("idp.partner.example")),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

        var executor = new DeclarativeHttpDataSourceExecutor(
            factory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            secrets,
            environment: new TestHostEnvironment("Development"),
            oauth2TokenProvider: tokenProvider);

        var descriptor = CreateOAuth2Descriptor();
        var ctx = CreateContext(descriptor);

        var rows1 = await executor.ExecuteAsync(ctx);
        var rows2 = await executor.ExecuteAsync(ctx);

        rows1.Count.ShouldBe(1);
        rows2.Count.ShouldBe(1);
        tokenCalls.ShouldBe(1);
        capturedAuthHeader.ShouldBe("Bearer tok-fresh-1");
        capturedTokenAuth.ShouldNotBeNull();
        capturedTokenAuth.ShouldStartWith("Basic ");
        capturedTokenBody.ShouldNotBeNull();
        capturedTokenBody.ShouldContain("grant_type=client_credentials");
        capturedTokenBody.ShouldContain("scope=orders.read");

        // Advance past expires_in - skew (300 - 60 = 240s) -> triggers refresh.
        clock.Advance(TimeSpan.FromSeconds(241));
        await executor.ExecuteAsync(ctx);
        tokenCalls.ShouldBe(2);
    }

    [Fact]
    public async Task TokenProvider_SingleFlight_ConcurrentColdReadsTriggerOneTokenRequest()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        int tokenCalls = 0;
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var tokenHandler = new StubHttpMessageHandler(async (_, ct) =>
        {
            Interlocked.Increment(ref tokenCalls);
            await gate.Task.WaitAsync(ct);
            return JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-singleflight","expires_in":300}""");
        });

        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler
        });

        using var tokenProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OptionsAllowingTokenHost("idp.partner.example")),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

        var descriptor = CreateOAuth2Descriptor();
        var tasks = Enumerable.Range(0, 12)
            .Select(_ => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a"))
            .ToArray();

        // Release the single in-flight token request.
        gate.SetResult();
        var tokens = await Task.WhenAll(tasks);

        tokenCalls.ShouldBe(1);
        tokens.ShouldAllBe(t => t == "tok-singleflight");
    }

    [Fact]
    public async Task Executor_Upstream401_ForcesOneRefreshAndRetry_Second401FailsClosedScrubbed()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        int tokenCalls = 0;
        int apiCalls = 0;

        var tokenHandler = new StubHttpMessageHandler((_, _) =>
        {
            var n = Interlocked.Increment(ref tokenCalls);
            return Task.FromResult(JsonResponse(HttpStatusCode.OK, $"{{\"access_token\":\"tok-{n}\",\"expires_in\":300}}"));
        });

        var apiHandler = new StubHttpMessageHandler((req, _) =>
        {
            var n = Interlocked.Increment(ref apiCalls);
            if (n == 1)
            {
                req.Headers.Authorization!.Parameter.ShouldBe("tok-1");
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
            }

            if (n == 2)
            {
                req.Headers.Authorization!.Parameter.ShouldBe("tok-2");
                return Task.FromResult(JsonResponse(HttpStatusCode.OK, """[{"id":"ok"}]"""));
            }

            // Subsequent calls always return 401 to verify second 401 fails closed.
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
        });

        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler,
            [DeclarativeHttpDataSourceExecutor.HttpClientName] = apiHandler
        });

        using var tokenProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OptionsAllowingTokenHost("idp.partner.example")),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

        var executor = new DeclarativeHttpDataSourceExecutor(
            factory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            secrets,
            environment: new TestHostEnvironment("Development"),
            oauth2TokenProvider: tokenProvider);

        var descriptor = CreateOAuth2Descriptor();
        var ctx = CreateContext(descriptor);

        // First call: 401 -> refresh -> retry succeeds.
        var rows = await executor.ExecuteAsync(ctx);
        rows.Count.ShouldBe(1);
        tokenCalls.ShouldBe(2);
        apiCalls.ShouldBe(2);

        // Next call: 401 -> refresh -> second 401 -> fails closed without secret/token leakage.
        var ex = await Should.ThrowAsync<HttpRequestException>(() => executor.ExecuteAsync(ctx));
        ex.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        ex.Message.ShouldNotContain("tok-");
        ex.Message.ShouldNotContain(ClientSecretValue);
        apiCalls.ShouldBe(4);
    }

    [Fact]
    public async Task TokenProvider_ClientSecretPost_AndFailureBackoff_DoNotLeakSecrets()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        int tokenCalls = 0;
        string? capturedBody = null;

        var tokenHandler = new StubHttpMessageHandler(async (req, ct) =>
        {
            Interlocked.Increment(ref tokenCalls);
            req.Headers.Authorization.ShouldBeNull();
            capturedBody = await req.Content!.ReadAsStringAsync(ct);
            return JsonResponse(
                HttpStatusCode.BadRequest,
                $"{{\"error\":\"invalid_client\",\"error_description\":\"bad secret {ClientSecretValue}\"}}");
        });

        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler
        });

        using var tokenProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OptionsAllowingTokenHost("idp.partner.example")),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

        var descriptor = CreateOAuth2Descriptor(authMethod: HttpOAuth2ClientAuthMethod.ClientSecretPost);

        var ex1 = await Should.ThrowAsync<HttpOAuth2TokenException>(() => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a"));
        ex1.OAuthErrorCode.ShouldBe("invalid_client");
        ex1.StatusCode.ShouldBe(400);
        ex1.Message.ShouldNotContain(ClientSecretValue);
        capturedBody.ShouldNotBeNull();
        capturedBody.ShouldContain("client_id=gateway-client");
        capturedBody.ShouldContain("client_secret=" + Uri.EscapeDataString(ClientSecretValue));

        // Immediate second call hits backoff without calling token endpoint again.
        var ex2 = await Should.ThrowAsync<HttpOAuth2TokenException>(() => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a"));
        ex2.Message.ShouldContain("backoff");
        tokenCalls.ShouldBe(1);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("http://idp.partner.example/oauth2/token")]
    [InlineData("https://user:pass@idp.partner.example/oauth2/token")]
    [InlineData("https://127.0.0.1/oauth2/token")]
    [InlineData("https://169.254.169.254/latest/meta-data")]
    [InlineData("https://10.0.0.5/oauth2/token")]
    [InlineData("https://untrusted-idp.example/oauth2/token")]
    public async Task SEC_1357_01_InvalidOrDisallowedTokenUrl_IsRejectedAtRegistrationAndCallTime(string badTokenUrl)
    {
        var opts = Options.Create(OptionsAllowingTokenHost("idp.partner.example"));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };

        // 1. Registration time (OpenApiIngestionService)
        var ingestion = new OpenApiIngestionService(
            new InMemoryTableMetadataRepository(),
            NullLogger<OpenApiIngestionService>.Instance,
            opts,
            secrets);

        const string spec = """
        {
          "openapi": "3.0.1",
          "info": { "title": "Orders API", "version": "1.0" },
          "servers": [{ "url": "https://api.partner.example" }],
          "paths": { "/orders": { "get": { "responses": { "200": { "description": "ok" } } } } },
          "components": { "schemas": { "Order": { "type": "object", "properties": { "id": { "type": "string" } } } } }
        }
        """;

        var result = await ingestion.IngestOpenApiJsonAsync(
            spec,
            domain: "ext",
            defaultBaseUrl: null,
            auth: new DatasourceAuthDto(
                Type: "oauth2",
                TokenUrl: badTokenUrl,
                ClientId: "svc-client",
                ClientSecret: ClientSecretValue));

        result.Success.ShouldBeFalse();
        result.ErrorMessage.ShouldNotBeNullOrWhiteSpace();
        result.ErrorMessage.ShouldNotContain(ClientSecretValue);

        // 2. Call time (HttpOAuth2TokenProvider)
        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>());
        using var provider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            opts);

        var descriptor = CreateOAuth2Descriptor(tokenUrl: badTokenUrl);
        await Should.ThrowAsync<SecurityException>(() => provider.GetAccessTokenAsync(descriptor, "tenant-a"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1357_02_SecretOutsideDatasourceNamespace_AndTokenRedirect_FailClosed()
    {
        var opts = Options.Create(OptionsAllowingTokenHost("idp.partner.example"));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };

        var redirectHandler = new StubHttpMessageHandler((_, _) =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.Found);
            resp.Headers.Location = new Uri("https://evil.example/steal");
            return Task.FromResult(resp);
        });

        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = redirectHandler
        });

        using var provider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            opts,
            environment: null,
            timeProvider: null,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

        // Secret ref outside datasource namespace fails closed.
        var badSecretDesc = CreateOAuth2Descriptor(secretRef: "Gateway:Security:SigningKey");
        await Should.ThrowAsync<SecurityException>(() => provider.GetAccessTokenAsync(badSecretDesc, "tenant-a"));

        // Redirect from token endpoint fails closed.
        var validDesc = CreateOAuth2Descriptor();
        await Should.ThrowAsync<SecurityException>(() => provider.GetAccessTokenAsync(validDesc, "tenant-a"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1357_03_OpenApiIngestion_StoresSecretOnlyInVault_NeverInDescriptor()
    {
        var opts = Options.Create(OptionsAllowingTokenHost("idp.partner.example"));
        var repo = new InMemoryTableMetadataRepository();
        var secrets = new InMemorySecretProvider();

        var ingestion = new OpenApiIngestionService(
            repo,
            NullLogger<OpenApiIngestionService>.Instance,
            opts,
            secrets);

        const string spec = """
        {
          "openapi": "3.0.1",
          "info": { "title": "Orders API", "version": "1.0" },
          "servers": [{ "url": "https://api.partner.example" }],
          "paths": { "/orders": { "get": { "responses": { "200": { "description": "ok" } } } } },
          "components": { "schemas": { "Order": { "type": "object", "properties": { "id": { "type": "string" } } } } }
        }
        """;

        var result = await ingestion.IngestOpenApiJsonAsync(
            spec,
            domain: "ext",
            defaultBaseUrl: null,
            auth: new DatasourceAuthDto(
                Type: "oauth2",
                TokenUrl: TokenUrl,
                ClientId: "svc-orders",
                ClientSecret: ClientSecretValue,
                Scope: "orders.read"));

        result.Success.ShouldBeTrue();
        var stored = repo.Tables.Values.ShouldHaveSingleItem();
        var endpoint = stored.Table.HttpEndpoint.ShouldNotBeNull();
        endpoint.AuthMode.ShouldBe(HttpAuthMode.OAuth2ClientCredentials);
        endpoint.OAuth2.ShouldNotBeNull();
        endpoint.OAuth2.TokenUrl.ShouldBe(TokenUrl);
        endpoint.OAuth2.ClientId.ShouldBe("svc-orders");
        endpoint.OAuth2.Scope.ShouldBe("orders.read");
        endpoint.ApiKeySecretName.ShouldNotBeNull();
        DatasourceSecretRefPolicy.IsInDatasourceNamespace(endpoint.ApiKeySecretName).ShouldBeTrue();

        var serialized = JsonSerializer.Serialize(endpoint);
        serialized.ShouldNotContain(ClientSecretValue);
        secrets.ContainsKey(endpoint.ApiKeySecretName).ShouldBeTrue();
    }

    [Fact]
    public async Task DatasourceTestingService_ReportsTokenAcquisitionAndUpstreamProbeSeparately()
    {
        var descriptor = CreateOAuth2Descriptor();
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("ext", "api", "orders"),
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "ext",
                SchemaName = "api",
                TableName = "orders",
                DataSourceType = DataSourceType.HttpDeclarative,
                HttpEndpoint = descriptor
            }
        };

        var repo = new InMemoryTableMetadataRepository();
        repo.Tables[table.Identifier.ToString()] = table;

        var audit = new RecordingAuditWriter();
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sid", "S-1-5-21-ADMIN"), new Claim("tid", "tenant-a")], "TestAuth"));

        // Case 1: Token acquisition fails -> FailedStep = token_acquisition, upstream never called.
        int upstreamCalls = 0;
        var failingTokenProvider = new FakeTokenProvider((_, _, _, _) =>
            throw new HttpOAuth2TokenException("OAuth2 token endpoint rejected the request (HTTP 401, error 'invalid_client').", "invalid_client", 401));
        var probeHandler = new StubHttpMessageHandler((req, _) =>
        {
            Interlocked.Increment(ref upstreamCalls);
            if (req.Method == HttpMethod.Head)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.MethodNotAllowed));
            }
            req.Headers.Authorization?.ToString().ShouldBe("Bearer live-probe-token");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
        });

        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [DeclarativeHttpDataSourceExecutor.HttpClientName] = probeHandler
        });

        var testingFailToken = new DatasourceTestingService(
            repo,
            factory,
            audit,
            environment: new TestHostEnvironment("Development"),
            oauth2TokenProvider: failingTokenProvider);

        var res1 = await testingFailToken.TestDatasourceAsync("ext", new DatasourceTestRequest(), principal);
        res1.IsSuccess.ShouldBeFalse();
        res1.Diagnostics.SecretResolutionStatus.ShouldBe("TokenAcquisitionFailed");
        res1.Diagnostics.ProbeDetails!["FailedStep"].ShouldBe("token_acquisition");
        res1.Diagnostics.ProbeDetails["OAuthErrorCode"].ShouldBe("invalid_client");
        upstreamCalls.ShouldBe(0);

        // Case 2: Token acquisition succeeds, upstream HEAD -> 405 -> GET preserves Bearer -> 403 -> FailedStep = upstream_probe.
        var okTokenProvider = new FakeTokenProvider((_, _, _, _) => Task.FromResult("live-probe-token"));
        var testingFailUpstream = new DatasourceTestingService(
            repo,
            factory,
            audit,
            environment: new TestHostEnvironment("Development"),
            oauth2TokenProvider: okTokenProvider);

        var res2 = await testingFailUpstream.TestDatasourceAsync("ext", new DatasourceTestRequest(), principal);
        res2.IsSuccess.ShouldBeFalse();
        res2.HttpStatusCode.ShouldBe(403);
        res2.Diagnostics.AuthHeaderApplied.ShouldBeTrue();
        res2.Diagnostics.SecretResolutionStatus.ShouldBe("TokenAcquired");
        res2.Diagnostics.ProbeDetails!["TokenAcquisition"].ShouldBe("Success");
        res2.Diagnostics.ProbeDetails["FailedStep"].ShouldBe("upstream_probe");
        upstreamCalls.ShouldBe(2);
    }

    [Fact]
    public async Task TokenProvider_FailureBackoff_PerSecondPollingOver60s_RecoversAfterWindowWithoutExtendingBackoff()
    {
        var start = new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(start);
        var healthyAt = start.AddSeconds(5);
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        int tokenCalls = 0;

        var tokenHandler = new StubHttpMessageHandler((_, _) =>
        {
            Interlocked.Increment(ref tokenCalls);
            if (clock.GetUtcNow() < healthyAt)
            {
                return Task.FromResult(JsonResponse(
                    HttpStatusCode.ServiceUnavailable,
                    """{"error":"temporarily_unavailable"}"""));
            }

            return Task.FromResult(JsonResponse(
                HttpStatusCode.OK,
                """{"access_token":"recovered-token","expires_in":300,"token_type":"Bearer"}"""));
        });

        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler
        });

        using var tokenProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OptionsAllowingTokenHost("idp.partner.example")),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

        var descriptor = CreateOAuth2Descriptor();

        // Fail at t=0s -> 1s backoff (retry allowed at t=1s).
        await Should.ThrowAsync<HttpOAuth2TokenException>(() => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a"));
        tokenCalls.ShouldBe(1);

        int? recoveredAtSecond = null;
        for (int second = 1; second <= 60; second++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));

            if (recoveredAtSecond is null)
            {
                try
                {
                    var token = await tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a");
                    token.ShouldBe("recovered-token");
                    recoveredAtSecond = second;
                }
                catch (HttpOAuth2TokenException ex)
                {
                    if (second is 2 or 4 or 5 or 6)
                    {
                        ex.Message.ShouldContain("backoff");
                    }
                }
            }
            else
            {
                var cached = await tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a");
                cached.ShouldBe("recovered-token");
            }
        }

        // Backoff windows: t=0 fails -> 1s (retries at t=1s), t=1s fails -> 2s (retries at t=3s),
        // t=3s fails -> 4s (next retry allowed at t=7s). Blocked calls at t=2,4,5,6s must not extend backoff.
        recoveredAtSecond.ShouldBe(7);
        tokenCalls.ShouldBe(4);
    }

    [Fact]
    public async Task TokenProvider_SingleFailure_SubSecondPollingDuringInitialWindow_SucceedsRightAfterInitialBackoff()
    {
        var start = new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(start);
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        int tokenCalls = 0;

        var tokenHandler = new StubHttpMessageHandler((_, _) =>
        {
            var n = Interlocked.Increment(ref tokenCalls);
            if (n == 1)
            {
                return Task.FromResult(JsonResponse(HttpStatusCode.ServiceUnavailable, """{"error":"temporarily_unavailable"}"""));
            }

            return Task.FromResult(JsonResponse(HttpStatusCode.OK, """{"access_token":"healthy-after-1s","expires_in":300}"""));
        });

        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler
        });

        using var tokenProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OptionsAllowingTokenHost("idp.partner.example")),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

        var descriptor = CreateOAuth2Descriptor();

        await Should.ThrowAsync<HttpOAuth2TokenException>(() => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a"));
        tokenCalls.ShouldBe(1);

        // Five blocked calls inside the initial 1s backoff window must not push out NextRetryAllowedUtc.
        for (int i = 0; i < 5; i++)
        {
            clock.Advance(TimeSpan.FromMilliseconds(150));
            var blockedEx = await Should.ThrowAsync<HttpOAuth2TokenException>(() => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a"));
            blockedEx.Message.ShouldContain("backoff");
        }
        tokenCalls.ShouldBe(1);

        // Advancing past the initial 1s window (5 * 150ms + 250ms = 1000ms) succeeds immediately.
        clock.Advance(TimeSpan.FromMilliseconds(250));
        var token = await tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a");
        token.ShouldBe("healthy-after-1s");
        tokenCalls.ShouldBe(2);
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private sealed class FakeTokenProvider(Func<HttpEndpointDescriptor, string?, bool, CancellationToken, Task<string>> handler)
        : IHttpOAuth2TokenProvider
    {
        public Task<string> GetAccessTokenAsync(HttpEndpointDescriptor descriptor, string? tenantId = null, bool forceRefresh = false, CancellationToken ct = default)
            => handler(descriptor, tenantId, forceRefresh, ct);
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => handler(request, cancellationToken);
    }

    private sealed class NamedHttpClientFactory(Dictionary<string, HttpMessageHandler> handlers) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) =>
            handlers.TryGetValue(name, out var h)
                ? new HttpClient(h, disposeHandler: false)
                : new HttpClient(new StubHttpMessageHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError))));
    }

    private sealed class InMemorySecretProvider : Dictionary<string, string>, IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretName) =>
            TryGetValue(secretName, out var val) ? Encoding.UTF8.GetBytes(val) : [];

        public void SetSecret(string secretName, byte[] value) =>
            this[secretName] = Encoding.UTF8.GetString(value);

        public bool DeleteSecret(string secretName) => Remove(secretName);
    }

    private sealed class AdjustableTestTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private sealed class TestHostEnvironment(string envName) : Microsoft.Extensions.Hosting.IHostEnvironment
    {
        public string EnvironmentName { get; set; } = envName;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = "/";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }

    private sealed class RecordingAuditWriter : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
    }

    private sealed class InMemoryTableMetadataRepository : ITableMetadataRepository
    {
        public Dictionary<string, TableMetadata> Tables { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier identifier, CancellationToken ct = default) =>
            Task.FromResult(Tables.TryGetValue(identifier.ToString(), out var t) ? t : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllActiveTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(Tables.Values.ToList());

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(Tables.Values.ToList());

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            Tables[metadata.Identifier.ToString()] = metadata;
            return Task.FromResult(metadata);
        }

        public Task UpsertTableMetadataBatchAsync(IReadOnlyList<TableMetadata> batch, CancellationToken ct = default)
        {
            foreach (var m in batch) Tables[m.Identifier.ToString()] = m;
            return Task.CompletedTask;
        }

        public Task DeactivateTableAsync(TableIdentifier identifier, CancellationToken ct = default) => Task.CompletedTask;
        public Task SetTableActiveStateAsync(TableIdentifier identifier, bool isActive, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<TableIdentifier>> GetActiveTableIdentifiersAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableIdentifier>>(Tables.Values.Select(t => t.Identifier).ToList());
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier identifier,
            IReadOnlyList<string> primaryKeyColumns,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) => Task.FromResult<TableKeyDefinitionChange?>(null);
    }
}
