using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Connectors;

public sealed partial class HttpOAuth2ClientCredentialsTests
{
    [Fact]
    public async Task TokenProvider_ForceRefresh_RespectsFailureBackoff_AcrossSequentialCalls()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        int tokenCalls = 0;

        var tokenHandler = new StubHttpMessageHandler((_, _) =>
        {
            Interlocked.Increment(ref tokenCalls);
            return Task.FromResult(JsonResponse(HttpStatusCode.ServiceUnavailable, """{"error":"temporarily_unavailable"}"""));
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

        for (int i = 0; i < 80; i++)
        {
            var ex = await Should.ThrowAsync<HttpOAuth2TokenException>(
                () => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: true));
            if (i > 0)
            {
                ex.Message.ShouldContain("backoff");
            }
        }

        tokenCalls.ShouldBe(1);

        // Advance within the 1s backoff window: forced calls still hit backoff without extending it.
        clock.Advance(TimeSpan.FromMilliseconds(500));
        for (int i = 0; i < 10; i++)
        {
            var ex = await Should.ThrowAsync<HttpOAuth2TokenException>(
                () => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: true));
            ex.Message.ShouldContain("backoff");
        }

        tokenCalls.ShouldBe(1);

        // Advance past the 1s backoff window: next call attempts the endpoint and enters the 2s window.
        clock.Advance(TimeSpan.FromMilliseconds(500));
        await Should.ThrowAsync<HttpOAuth2TokenException>(
            () => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: true));
        tokenCalls.ShouldBe(2);

        clock.Advance(TimeSpan.FromSeconds(1));
        for (int i = 0; i < 10; i++)
        {
            var ex = await Should.ThrowAsync<HttpOAuth2TokenException>(
                () => tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: true));
            ex.Message.ShouldContain("backoff");
        }

        tokenCalls.ShouldBe(2);
    }

    [Fact]
    public async Task TokenProvider_ForceRefresh_EnforcesMinimumInterval_AgainstSucceedingEndpoint()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        int tokenCalls = 0;

        var tokenHandler = new StubHttpMessageHandler((_, _) =>
        {
            var n = Interlocked.Increment(ref tokenCalls);
            return Task.FromResult(JsonResponse(HttpStatusCode.OK, $"{{\"access_token\":\"tok-{n}\",\"expires_in\":300}}"));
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

        for (int i = 0; i < 100; i++)
        {
            var token = await tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: true);
            token.ShouldBe("tok-1");
            if (i < 99)
            {
                clock.Advance(TimeSpan.FromMilliseconds(45)); // total < 5s
            }
        }

        tokenCalls.ShouldBe(1);

        // Advance past the minimum forced-refresh interval: one more refresh is permitted.
        clock.Advance(TimeSpan.FromSeconds(1));
        for (int i = 0; i < 20; i++)
        {
            var token = await tokenProvider.GetAccessTokenAsync(descriptor, "tenant-a", forceRefresh: true);
            token.ShouldBe("tok-2");
        }

        tokenCalls.ShouldBe(2);
    }

    [Fact]
    public async Task Executor_ContinuousUpstream401_ThrottlesForcedTokenRefreshesPerCooldownInterval()
    {
        var clock = new AdjustableTestTimeProvider(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        var secrets = new InMemorySecretProvider { [SecretRef] = ClientSecretValue };
        int tokenCalls = 0;

        var tokenHandler = new StubHttpMessageHandler((_, _) =>
        {
            var n = Interlocked.Increment(ref tokenCalls);
            return Task.FromResult(JsonResponse(HttpStatusCode.OK, $"{{\"access_token\":\"tok-{n}\",\"expires_in\":300}}"));
        });

        var apiHandler = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)));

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

        // 10 continuous upstream 401 requests within the cooldown window issue initial acquire + 1 forced refresh.
        for (int i = 0; i < 10; i++)
        {
            var ex = await Should.ThrowAsync<HttpRequestException>(() => executor.ExecuteAsync(ctx));
            ex.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }

        tokenCalls.ShouldBe(2);

        // After the forced-refresh cooldown elapses, the next batch triggers at most one more refresh.
        clock.Advance(HttpOAuth2TokenProvider.MinForceRefreshInterval);
        for (int i = 0; i < 5; i++)
        {
            var ex = await Should.ThrowAsync<HttpRequestException>(() => executor.ExecuteAsync(ctx));
            ex.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }

        tokenCalls.ShouldBe(3);
    }
}
