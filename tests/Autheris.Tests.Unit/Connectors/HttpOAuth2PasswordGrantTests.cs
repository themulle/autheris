using System;
using System.Collections.Concurrent;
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
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Connectors;

/// <summary>OAuth2 resource owner password grant (<see cref="HttpAuthMode.OAuth2Password"/>) for declarative HTTP data sources.</summary>
public sealed class HttpOAuth2PasswordGrantTests
{
    private const string PasswordRef = "datasource:ext:_gitsync:orders:idp";
    private const string ClientSecretRef = PasswordRef + "-client-secret";
    private const string PasswordValue = "tech-user-password-7731";
    private const string ClientSecretValue = "confidential-client-secret-4410";
    private const string Username = "tech-user";
    private const string UpstreamBaseUrl = "https://api.partner.example";
    private const string TokenUrl = "https://idp.partner.example/realms/x/protocol/openid-connect/token";

    private static HttpEndpointDescriptor CreateDescriptor(
        HttpOAuth2ClientAuthMethod authMethod = HttpOAuth2ClientAuthMethod.ClientSecretBasic,
        string tokenUrl = TokenUrl,
        string? username = Username,
        string? scope = "orders.read") => new()
    {
        Id = Guid.Parse("22222222-3333-4444-5555-666666666666"),
        Name = "orders-api",
        BaseUrl = UpstreamBaseUrl,
        PathTemplate = "/v1/orders",
        Method = "GET",
        AuthMode = HttpAuthMode.OAuth2Password,
        ApiKeyHeaderName = "Authorization",
        ApiKeySecretName = PasswordRef,
        OAuth2 = new HttpOAuth2Config(tokenUrl, "orders-client", scope, authMethod, 60, username)
    };

    private static InMemorySecretProvider AllSecrets() => new()
    {
        [PasswordRef] = PasswordValue,
        [ClientSecretRef] = ClientSecretValue
    };

    private static IOptions<GatewayOptions> TrustedTokenHost() => Options.Create(new GatewayOptions
    {
        Egress = new OutboundEgressOptions
        {
            TrustedInternalHosts = ["idp.partner.example"],
            TrustedIntegrations = [EgressIntegrations.OAuth2TokenEndpoints]
        }
    });

    private static HttpOAuth2TokenProvider CreateProvider(
        StubHttpMessageHandler tokenHandler,
        IKeyVaultSecretProvider secrets,
        TimeProvider? clock = null,
        ILogger<HttpOAuth2TokenProvider>? logger = null,
        IOptions<GatewayOptions>? options = null) =>
        new(
            new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler> { [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler }),
            logger ?? NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            options ?? TrustedTokenHost(),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);

    [Fact]
    public async Task ClientSecretBasic_SendsPasswordGrantWithBasicClientAuth()
    {
        var requests = new RecordedRequests();
        var handler = requests.Handler(_ => JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-1","expires_in":300}"""));
        using var provider = CreateProvider(handler, AllSecrets());

        var token = await provider.GetAccessTokenAsync(CreateDescriptor());

        token.ShouldBe("tok-1");
        var sent = requests.Single();
        var form = sent.Form;
        form["grant_type"].ShouldBe("password");
        form["username"].ShouldBe(Username);
        form["password"].ShouldBe(PasswordValue);
        form["scope"].ShouldBe("orders.read");
        form.ShouldNotContainKey("client_secret");
        form.ShouldNotContainKey("client_id");
        sent.Authorization.ShouldBe("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"orders-client:{ClientSecretValue}")));
    }

    [Fact]
    public async Task ClientSecretPost_SendsClientCredentialsInBody()
    {
        var requests = new RecordedRequests();
        var handler = requests.Handler(_ => JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-post","expires_in":300}"""));
        using var provider = CreateProvider(handler, AllSecrets());

        var token = await provider.GetAccessTokenAsync(CreateDescriptor(HttpOAuth2ClientAuthMethod.ClientSecretPost, scope: null));

        token.ShouldBe("tok-post");
        var sent = requests.Single();
        sent.Authorization.ShouldBeNull();
        sent.Form["grant_type"].ShouldBe("password");
        sent.Form["client_id"].ShouldBe("orders-client");
        sent.Form["client_secret"].ShouldBe(ClientSecretValue);
        sent.Form.ShouldNotContainKey("scope");
    }

    [Fact]
    public async Task PublicClient_SendsClientIdOnly_AndNeedsNoClientSecret()
    {
        var requests = new RecordedRequests();
        var handler = requests.Handler(_ => JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-public","expires_in":300}"""));
        using var provider = CreateProvider(handler, new InMemorySecretProvider { [PasswordRef] = PasswordValue });

        var token = await provider.GetAccessTokenAsync(CreateDescriptor(HttpOAuth2ClientAuthMethod.None));

        token.ShouldBe("tok-public");
        var sent = requests.Single();
        sent.Authorization.ShouldBeNull();
        sent.Form["client_id"].ShouldBe("orders-client");
        sent.Form.ShouldNotContainKey("client_secret");
        sent.Form["password"].ShouldBe(PasswordValue);
    }

    [Fact]
    public async Task Executor_SendsBearerToken_AndCachesUntilExpiryMinusSkew()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = AllSecrets();
        var requests = new RecordedRequests();
        var tokenHandler = requests.Handler(_ => JsonResponse(HttpStatusCode.OK, $$"""{"access_token":"tok-{{requests.Count}}","expires_in":300}"""));
        string? upstreamAuth = null;
        var apiHandler = new StubHttpMessageHandler((req, _) =>
        {
            upstreamAuth = req.Headers.Authorization?.ToString();
            return Task.FromResult(JsonResponse(HttpStatusCode.OK, """[{"id":"1","total":42}]"""));
        });
        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler>
        {
            [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler,
            [DeclarativeHttpDataSourceExecutor.HttpClientName] = apiHandler
        });
        using var provider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            TrustedTokenHost(),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);
        var executor = new DeclarativeHttpDataSourceExecutor(
            factory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            secrets,
            environment: new DevelopmentHostEnvironment(),
            oauth2TokenProvider: provider);
        var ctx = CreateContext(CreateDescriptor());

        (await executor.ExecuteAsync(ctx)).Count.ShouldBe(1);
        await executor.ExecuteAsync(ctx);

        requests.Count.ShouldBe(1);
        upstreamAuth.ShouldBe("Bearer tok-1");

        // 300s lifetime - 60s skew: still cached at 239s, refreshed after 241s.
        clock.Advance(TimeSpan.FromSeconds(239));
        await executor.ExecuteAsync(ctx);
        requests.Count.ShouldBe(1);

        clock.Advance(TimeSpan.FromSeconds(2));
        await executor.ExecuteAsync(ctx);
        requests.Count.ShouldBe(2);
        upstreamAuth.ShouldBe("Bearer tok-2");
    }

    [Fact]
    public async Task RefreshToken_IsUsedOnExpiry_AndKeptWhenTheIdpIssuesNoNewOne()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var requests = new RecordedRequests();
        var handler = requests.Handler(r => r.Form["grant_type"] == "password"
            ? JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-pw","expires_in":120,"refresh_token":"rt-1"}""")
            : JsonResponse(HttpStatusCode.OK, $$"""{"access_token":"tok-rt-{{requests.Count}}","expires_in":120}"""));
        using var provider = CreateProvider(handler, AllSecrets(), clock);
        var descriptor = CreateDescriptor();

        (await provider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-pw");

        clock.Advance(TimeSpan.FromSeconds(120));
        (await provider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-rt-2");

        clock.Advance(TimeSpan.FromSeconds(120));
        (await provider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-rt-3");

        requests.Count.ShouldBe(3);
        foreach (var refresh in requests.All.Skip(1))
        {
            refresh.Form["grant_type"].ShouldBe("refresh_token");
            refresh.Form["refresh_token"].ShouldBe("rt-1");
            refresh.Form.ShouldNotContainKey("password");
            refresh.Form.ShouldNotContainKey("username");
            refresh.Authorization.ShouldNotBeNull().ShouldStartWith("Basic ");
        }
    }

    [Fact]
    public async Task RejectedRefreshToken_FallsBackToThePasswordGrantOnce()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var requests = new RecordedRequests();
        var passwordGrants = 0;
        var handler = requests.Handler(r =>
        {
            if (r.Form["grant_type"] == "refresh_token")
            {
                return JsonResponse(HttpStatusCode.BadRequest, """{"error":"invalid_grant"}""");
            }

            passwordGrants++;
            return JsonResponse(HttpStatusCode.OK, $$"""{"access_token":"tok-pw-{{passwordGrants}}","expires_in":120,"refresh_token":"rt-{{passwordGrants}}"}""");
        });
        using var provider = CreateProvider(handler, AllSecrets(), clock);
        var descriptor = CreateDescriptor();

        (await provider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-pw-1");
        clock.Advance(TimeSpan.FromSeconds(120));

        (await provider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-pw-2");

        requests.All.Select(r => r.Form["grant_type"]).ShouldBe(["password", "refresh_token", "password"]);
        requests.All[1].Form["refresh_token"].ShouldBe("rt-1");
    }

    [Fact]
    public async Task RejectedRefreshAndPasswordGrant_FailAfterExactlyOneFallback()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var requests = new RecordedRequests();
        var handler = requests.Handler(_ => requests.Count == 1
            ? JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-pw","expires_in":120,"refresh_token":"rt-1"}""")
            : JsonResponse(HttpStatusCode.BadRequest, """{"error":"invalid_grant"}"""));
        using var provider = CreateProvider(handler, AllSecrets(), clock);
        var descriptor = CreateDescriptor();

        await provider.GetAccessTokenAsync(descriptor);
        clock.Advance(TimeSpan.FromSeconds(120));

        var ex = await Should.ThrowAsync<HttpOAuth2TokenException>(() => provider.GetAccessTokenAsync(descriptor));
        ex.OAuthErrorCode.ShouldBe("invalid_grant");
        requests.All.Select(r => r.Form["grant_type"]).ShouldBe(["password", "refresh_token", "password"]);
    }

    [Fact]
    public async Task ForcedRefresh_UsesTheRefreshToken()
    {
        var requests = new RecordedRequests();
        var handler = requests.Handler(r => r.Form["grant_type"] == "password"
            ? JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-pw","expires_in":300,"refresh_token":"rt-1"}""")
            : JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-forced","expires_in":300,"refresh_token":"rt-2"}"""));
        using var provider = CreateProvider(handler, AllSecrets());
        var descriptor = CreateDescriptor();

        await provider.GetAccessTokenAsync(descriptor);
        (await provider.GetAccessTokenAsync(descriptor, forceRefresh: true)).ShouldBe("tok-forced");

        requests.All[1].Form["grant_type"].ShouldBe("refresh_token");
    }

    [Fact]
    public async Task PasswordAndClientCredentialsSources_DoNotShareCacheEntries()
    {
        var requests = new RecordedRequests();
        var handler = requests.Handler(r => JsonResponse(HttpStatusCode.OK, $$"""{"access_token":"tok-{{r.Form["grant_type"]}}","expires_in":300}"""));
        using var provider = CreateProvider(handler, AllSecrets());
        var password = CreateDescriptor();
        var otherUser = CreateDescriptor(username: "other-user");

        (await provider.GetAccessTokenAsync(password)).ShouldBe("tok-password");
        await provider.GetAccessTokenAsync(otherUser);

        requests.Count.ShouldBe(2);
        requests.All[1].Form["username"].ShouldBe("other-user");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1915_PasswordGrant_NeverLeaksPasswordClientSecretOrTokensInErrors()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var logger = new RecordingLogger();
        var requests = new RecordedRequests();
        var handler = requests.Handler(_ => requests.Count == 1
            ? JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-secret-access","expires_in":120,"refresh_token":"rt-secret-refresh"}""")
            : JsonResponse(
                HttpStatusCode.BadRequest,
                $$"""{"error":"invalid_grant","error_description":"bad {{PasswordValue}} {{ClientSecretValue}} rt-secret-refresh tok-secret-access"}"""));
        using var provider = CreateProvider(handler, AllSecrets(), clock, logger);
        var descriptor = CreateDescriptor(HttpOAuth2ClientAuthMethod.ClientSecretPost);

        await provider.GetAccessTokenAsync(descriptor);
        clock.Advance(TimeSpan.FromSeconds(120));
        var ex = await Should.ThrowAsync<HttpOAuth2TokenException>(() => provider.GetAccessTokenAsync(descriptor));

        string[] secrets = [PasswordValue, ClientSecretValue, "rt-secret-refresh", "tok-secret-access", "error_description"];
        foreach (var secret in secrets)
        {
            ex.ToString().ShouldNotContain(secret);
            logger.Messages.ShouldAllBe(m => !m.Contains(secret, StringComparison.Ordinal));
        }

        // The cached entry never renders a token, and the descriptor never carries a secret.
        System.Text.Json.JsonSerializer.Serialize(descriptor).ShouldNotContain(PasswordValue);

        // The connectivity test records the scrubbed token failure in its result and audit trail only.
        var audit = new RecordingAuditWriter();
        var testing = new DatasourceTestingService(
            new SingleTableRepository(descriptor),
            new NamedHttpClientFactory([]),
            audit,
            environment: new DevelopmentHostEnvironment(),
            oauth2TokenProvider: provider);
        clock.Advance(TimeSpan.FromSeconds(60));
        var result = await testing.TestDatasourceAsync(
            "ext",
            new DatasourceTestRequest(),
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sid", "S-1-5-21-ADMIN")], "TestAuth")));

        result.IsSuccess.ShouldBeFalse();
        result.Diagnostics.ProbeDetails!["FailedStep"].ShouldBe("token_acquisition");
        result.Diagnostics.ProbeDetails["OAuthErrorCode"].ShouldBe("invalid_grant");
        audit.Entries.ShouldNotBeEmpty();
        foreach (var secret in secrets)
        {
            result.ErrorMessage.ShouldNotBeNull().ShouldNotContain(secret);
            audit.Entries.ShouldAllBe(e => e.DetailsJson == null || !e.DetailsJson.Contains(secret, StringComparison.Ordinal));
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("http://idp.partner.example/token")]
    [InlineData("https://evil.attacker.example/token")]
    [InlineData("https://user:pw@idp.partner.example/token")]
    [InlineData("https://127.0.0.1/token")]
    public async Task SEC_1915_PasswordGrant_DisallowedTokenUrl_IsRejectedBeforeAnyRequest(string badTokenUrl)
    {
        var requests = new RecordedRequests();
        var handler = requests.Handler(_ => JsonResponse(HttpStatusCode.OK, """{"access_token":"x","expires_in":300}"""));
        using var provider = CreateProvider(handler, AllSecrets(), options: Options.Create(new GatewayOptions()));

        await Should.ThrowAsync<SecurityException>(() => provider.GetAccessTokenAsync(CreateDescriptor(tokenUrl: badTokenUrl)));
        requests.Count.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1915_PasswordGrant_MissingClientSecretOrPassword_FailsClosedWithoutRequest()
    {
        var requests = new RecordedRequests();
        var handler = requests.Handler(_ => JsonResponse(HttpStatusCode.OK, """{"access_token":"x","expires_in":300}"""));

        // Confidential client without the "-client-secret" key: never downgraded to a public client.
        using (var noClientSecret = CreateProvider(handler, new InMemorySecretProvider { [PasswordRef] = PasswordValue }))
        {
            await Should.ThrowAsync<SecurityException>(() => noClientSecret.GetAccessTokenAsync(CreateDescriptor()));
            await Should.ThrowAsync<SecurityException>(() => noClientSecret.GetAccessTokenAsync(CreateDescriptor(HttpOAuth2ClientAuthMethod.ClientSecretPost)));
        }

        using (var noPassword = CreateProvider(handler, new InMemorySecretProvider { [ClientSecretRef] = ClientSecretValue }))
        {
            await Should.ThrowAsync<SecurityException>(() => noPassword.GetAccessTokenAsync(CreateDescriptor()));
            await Should.ThrowAsync<SecurityException>(() => noPassword.GetAccessTokenAsync(CreateDescriptor(HttpOAuth2ClientAuthMethod.None)));
        }

        using (var complete = CreateProvider(handler, AllSecrets()))
        {
            await Should.ThrowAsync<SecurityException>(() => complete.GetAccessTokenAsync(CreateDescriptor(username: null)));

            // A public client is only valid for the password grant.
            var clientCredentials = new HttpEndpointDescriptor
            {
                BaseUrl = UpstreamBaseUrl,
                AuthMode = HttpAuthMode.OAuth2ClientCredentials,
                ApiKeySecretName = PasswordRef,
                OAuth2 = new HttpOAuth2Config(TokenUrl, "orders-client", ClientAuthMethod: HttpOAuth2ClientAuthMethod.None)
            };
            await Should.ThrowAsync<SecurityException>(() => complete.GetAccessTokenAsync(clientCredentials));
        }

        requests.Count.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1915_PasswordGrant_SecretOutsideDomainNamespace_FailsClosed()
    {
        var requests = new RecordedRequests();
        var handler = requests.Handler(_ => JsonResponse(HttpStatusCode.OK, """{"access_token":"x","expires_in":300}"""));
        var secrets = AllSecrets();
        secrets["Gateway:Security:SigningKey"] = "operator-key";
        secrets["Gateway:Security:SigningKey-client-secret"] = "operator-key";
        using var provider = CreateProvider(handler, secrets);

        await Should.ThrowAsync<SecurityException>(() => provider.GetAccessTokenAsync(CreateDescriptor(), false, "other-domain"));

        var outside = CreateDescriptor();
        var operatorRef = new HttpEndpointDescriptor
        {
            Id = outside.Id,
            BaseUrl = outside.BaseUrl,
            AuthMode = HttpAuthMode.OAuth2Password,
            ApiKeySecretName = "Gateway:Security:SigningKey",
            OAuth2 = outside.OAuth2
        };
        await Should.ThrowAsync<SecurityException>(() => provider.GetAccessTokenAsync(operatorRef));

        requests.Count.ShouldBe(0);
        DatasourceSecretRefPolicy.PasswordGrantClientSecretRef(PasswordRef).ShouldBe(ClientSecretRef);
    }

    private static DataSourceExecutionContext CreateContext(HttpEndpointDescriptor descriptor)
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

        return new DataSourceExecutionContext(
            "ext",
            metadata,
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sid", "S-1-5-21-1000")], "TestAuth")),
            TableAccessDecision.Allowed(metadata.Identifier, new Dictionary<string, ColumnAccessLevel>()),
            new Dictionary<string, object?>(),
            ["id", "total"],
            null,
            0,
            100);
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private sealed record SentTokenRequest(string? Authorization, IReadOnlyDictionary<string, string> Form);

    private sealed class RecordedRequests
    {
        private readonly ConcurrentQueue<SentTokenRequest> _requests = new();

        public int Count => _requests.Count;

        public IReadOnlyList<SentTokenRequest> All => [.. _requests];

        public SentTokenRequest Single() => _requests.ShouldHaveSingleItem();

        public StubHttpMessageHandler Handler(Func<SentTokenRequest, HttpResponseMessage> respond) =>
            new(async (req, ct) =>
            {
                var body = await req.Content!.ReadAsStringAsync(ct);
                var form = body.Split('&', StringSplitOptions.RemoveEmptyEntries)
                    .Select(pair => pair.Split('=', 2))
                    .ToDictionary(p => WebUtility.UrlDecode(p[0]), p => WebUtility.UrlDecode(p[1]), StringComparer.Ordinal);
                var sent = new SentTokenRequest(req.Headers.Authorization?.ToString(), form);
                _requests.Enqueue(sent);
                return respond(sent);
            });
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

    private sealed class DevelopmentHostEnvironment : Microsoft.Extensions.Hosting.IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Development";
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = "/";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }

    private sealed class RecordingLogger : ILogger<HttpOAuth2TokenProvider>
    {
        public ConcurrentQueue<string> Messages { get; } = new();

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Messages.Enqueue(formatter(state, exception) + " " + exception);
    }

    private sealed class RecordingAuditWriter : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
    }

    private sealed class SingleTableRepository(HttpEndpointDescriptor descriptor) : ITableMetadataRepository
    {
        private readonly TableMetadata _table = new()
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

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier identifier, CancellationToken ct = default) =>
            Task.FromResult<TableMetadata?>(identifier == _table.Identifier ? _table : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllActiveTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([_table]);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([_table]);

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) => Task.FromResult(metadata);

        public Task UpsertTableMetadataBatchAsync(IReadOnlyList<TableMetadata> batch, CancellationToken ct = default) => Task.CompletedTask;

        public Task DeactivateTableAsync(TableIdentifier identifier, CancellationToken ct = default) => Task.CompletedTask;

        public Task SetTableActiveStateAsync(TableIdentifier identifier, bool isActive, CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<TableIdentifier>> GetActiveTableIdentifiersAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableIdentifier>>([_table.Identifier]);

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier identifier,
            IReadOnlyList<string> primaryKeyColumns,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) => Task.FromResult<TableKeyDefinitionChange?>(null);
    }
}
