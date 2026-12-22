using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Connectors;

/// <summary>#1936: a replaced client secret or password drops the OAuth2 tokens acquired with it.</summary>
[Trait("Category", "Security")]
public sealed class HttpOAuth2SecretChangeTests
{
    private const string SecretRef = "datasource:ext:tenant-a:orders:oauth2";
    private const string ClientSecretValue = "super-secret-oauth-client-value-9988";

    private static GatewayOptions OptionsAllowingTokenHost(params string[] hosts) => new()
    {
        Egress = new OutboundEgressOptions
        {
            TrustedInternalHosts = [.. hosts],
            TrustedIntegrations = [EgressIntegrations.OAuth2TokenEndpoints]
        }
    };

    private static HttpEndpointDescriptor CreateOAuth2Descriptor() => new()
    {
        Id = Guid.Parse("11111111-2222-3333-4444-555555555555"),
        Name = "orders-api",
        BaseUrl = "https://api.partner.example",
        PathTemplate = "/v1/orders",
        Method = "GET",
        AuthMode = HttpAuthMode.OAuth2ClientCredentials,
        ApiKeyHeaderName = "Authorization",
        ApiKeySecretName = SecretRef,
        OAuth2 = new HttpOAuth2Config("https://idp.partner.example/oauth2/token", "gateway-client", "orders.read", HttpOAuth2ClientAuthMethod.ClientSecretBasic, 60)
    };

    [Fact]
    public async Task ChangedSecret_DropsTheTokensAcquiredWithIt_AndOnlyThose()
    {
        // #1936: a replaced client secret must not keep serving a token acquired with the old one.
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        var tokenCalls = 0;
        var tokenHandler = new StubHttpMessageHandler((_, _) =>
        {
            var n = Interlocked.Increment(ref tokenCalls);
            return Task.FromResult(JsonResponse(HttpStatusCode.OK, $$"""{"access_token":"tok-{{n}}","expires_in":300,"token_type":"Bearer"}"""));
        });
        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler> { [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler });
        using var tokenProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OptionsAllowingTokenHost("idp.partner.example")),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);
        var descriptor = CreateOAuth2Descriptor();
        (await tokenProvider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-1");

        ((ISecretChangeListener)tokenProvider).OnSecretChanged("datasource:ext:tenant-a:other:oauth2");
        (await tokenProvider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-1");

        ((ISecretChangeListener)tokenProvider).OnSecretChanged(SecretRef.ToUpperInvariant());
        (await tokenProvider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-2");

        ((ISecretChangeListener)tokenProvider).OnSecretChanged(SecretRef + DatasourceSecretRefPolicy.PasswordGrantClientSecretSuffix);
        (await tokenProvider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-3");

        ((ISecretChangeListener)tokenProvider).OnAllSecretsChanged();
        (await tokenProvider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-4");
        tokenCalls.ShouldBe(4);
    }

    [Theory]
    [InlineData("secret")]
    [InlineData("password-grant-client-secret")]
    [InlineData("all")]
    public async Task TokenRequestInFlightDuringInvalidation_IsNotCached(string invalidation)
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        var tokenCalls = 0;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenHandler = new StubHttpMessageHandler(async (_, _) =>
        {
            var n = Interlocked.Increment(ref tokenCalls);
            if (n == 1)
            {
                entered.SetResult();
                await release.Task;
            }

            return JsonResponse(HttpStatusCode.OK, $$"""{"access_token":"tok-{{n}}","expires_in":300,"token_type":"Bearer"}""");
        });
        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler> { [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler });
        using var tokenProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OptionsAllowingTokenHost("idp.partner.example")),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);
        var descriptor = CreateOAuth2Descriptor();

        var inFlight = tokenProvider.GetAccessTokenAsync(descriptor);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        var listener = (ISecretChangeListener)tokenProvider;
        switch (invalidation)
        {
            case "secret": listener.OnSecretChanged(SecretRef); break;
            case "password-grant-client-secret": listener.OnSecretChanged(SecretRef + DatasourceSecretRefPolicy.PasswordGrantClientSecretSuffix); break;
            default: listener.OnAllSecretsChanged(); break;
        }

        release.SetResult();
        (await inFlight).ShouldBe("tok-1");

        // the result of the request that began before the change was not stored: the next call acquires a new token.
        (await tokenProvider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-2");
        tokenCalls.ShouldBe(2);
    }

    [Fact]
    public async Task FailureOfARequestInFlightDuringInvalidation_LeavesNoBackoff()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        var tokenCalls = 0;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenHandler = new StubHttpMessageHandler(async (_, _) =>
        {
            var n = Interlocked.Increment(ref tokenCalls);
            if (n == 1)
            {
                entered.SetResult();
                await release.Task;
                return JsonResponse(HttpStatusCode.Unauthorized, """{"error":"invalid_client"}""");
            }

            return JsonResponse(HttpStatusCode.OK, $$"""{"access_token":"tok-{{n}}","expires_in":300,"token_type":"Bearer"}""");
        });
        var factory = new NamedHttpClientFactory(new Dictionary<string, HttpMessageHandler> { [HttpOAuth2TokenProvider.HttpClientName] = tokenHandler });
        using var tokenProvider = new HttpOAuth2TokenProvider(
            factory,
            NullLogger<HttpOAuth2TokenProvider>.Instance,
            secrets,
            Options.Create(OptionsAllowingTokenHost("idp.partner.example")),
            environment: null,
            timeProvider: clock,
            resolvedUrlValidator: (_, _, _) => Task.CompletedTask);
        var descriptor = CreateOAuth2Descriptor();

        var inFlight = tokenProvider.GetAccessTokenAsync(descriptor);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        ((ISecretChangeListener)tokenProvider).OnSecretChanged(SecretRef);
        release.SetResult();
        await Should.ThrowAsync<Exception>(() => inFlight);

        // the failure belongs to the replaced secret, so the new one is tried at once (no failure backoff at the same instant).
        (await tokenProvider.GetAccessTokenAsync(descriptor)).ShouldBe("tok-2");
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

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
    }

    private sealed class AdjustableTestTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private readonly DateTimeOffset _now = start;

        public override DateTimeOffset GetUtcNow() => _now;
    }
}
