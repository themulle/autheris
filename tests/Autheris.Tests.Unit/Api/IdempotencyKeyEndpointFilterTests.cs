namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Extensions;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Idempotency;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class IdempotencyKeyEndpointFilterTests
{
    private static readonly IdempotencyKeyEndpointFilter Filter = new();

    private sealed class SpyStore(IIdempotencyStore inner) : IIdempotencyStore
    {
        public ConcurrentQueue<string> Sets { get; } = new();

        public Task<T?> GetAsync<T>(string key, CancellationToken ct = default) where T : class => inner.GetAsync<T>(key, ct);

        public Task<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class
        {
            Sets.Enqueue("reserve:" + key);
            return inner.SetIfNotExistsAsync(key, value, ttl, ct);
        }

        public Task SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class
        {
            Sets.Enqueue("set:" + key);
            return inner.SetAsync(key, value, ttl, ct);
        }

        public Task RemoveAsync(string key, CancellationToken ct = default) => inner.RemoveAsync(key, ct);
    }

    private sealed class Handler
    {
        public int Calls;
        public Func<HttpContext, object?> Respond { get; set; } = _ => Results.Ok(new { id = 1 });
        public Func<Task>? Gate { get; set; }

        public async ValueTask<object?> RunAsync(EndpointFilterInvocationContext ctx)
        {
            Interlocked.Increment(ref Calls);
            if (Gate is not null)
            {
                await Gate().ConfigureAwait(false);
            }

            return Respond(ctx.HttpContext);
        }
    }

    private static DefaultHttpContext Ctx(
        IIdempotencyStore? store,
        string? key = "key-1",
        string method = "POST",
        string path = "/api/v1/things",
        string query = "",
        string body = "{\"a\":1}",
        string tenant = "tenant_a",
        string? sid = "S-1-5-21-1",
        string? clientId = null,
        bool withTenant = true)
    {
        var services = new ServiceCollection().AddLogging();
        if (store is not null)
        {
            services.AddSingleton(store);
        }

        var ctx = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        ctx.Request.Method = method;
        ctx.Request.Path = path;
        ctx.Request.QueryString = new QueryString(query);
        if (key is not null)
        {
            ctx.Request.Headers[IdempotentResponses.HeaderName] = key;
        }

        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        ctx.Response.Body = new MemoryStream();
        var claims = new List<Claim>();
        if (clientId is not null)
        {
            claims.Add(new Claim("client_id", clientId));
            claims.Add(new Claim("idtyp", "app"));
        }

        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
        var security = new SecurityPrincipalContext
        {
            UserSid = new Sid(sid ?? string.Empty),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
        ctx.Items[SecurityPrincipalContext.ItemKey] = withTenant ? security with { TenantId = new TenantId(tenant) } : security;
        return ctx;
    }

    private static Task<object?> RunAsync(HttpContext ctx, Handler handler) =>
        Filter.InvokeAsync(new DefaultEndpointFilterInvocationContext(ctx), handler.RunAsync).AsTask();

    private static int StatusOf(object? result) => ((IStatusCodeHttpResult)result!).StatusCode!.Value;

    private static string CodeOf(object? result) =>
        ((ProblemHttpResult)result!).ProblemDetails.Extensions["code"]!.ToString()!;

    private static IIdempotencyStore NewStore(int max = InMemoryIdempotencyStore.DefaultMaxEntries) => new InMemoryIdempotencyStore(max);

    [Fact]
    public async Task No_header_passes_through_and_stores_nothing()
    {
        var spy = new SpyStore(NewStore());
        var handler = new Handler();

        var result = await RunAsync(Ctx(spy, key: null), handler);

        StatusOf(result).ShouldBe(200);
        handler.Calls.ShouldBe(1);
        spy.Sets.ShouldBeEmpty();
    }

    [Fact]
    public async Task Same_key_and_body_replays_status_body_etag_and_location_and_runs_handler_once()
    {
        var store = NewStore();
        var handler = new Handler
        {
            Respond = c =>
            {
                c.Response.Headers.ETag = "\"v1\"";
                c.Response.Headers.Location = "/api/v1/things/7";
                return Results.Ok(new { id = 7 });
            }
        };

        var first = await RunAsync(Ctx(store), handler);
        var secondCtx = Ctx(store);
        var second = await RunAsync(secondCtx, handler);
        await ((IResult)second!).ExecuteAsync(secondCtx);

        StatusOf(first).ShouldBe(200);
        StatusOf(second).ShouldBe(200);
        handler.Calls.ShouldBe(1);
        secondCtx.Response.Headers["Idempotent-Replayed"].ToString().ShouldBe("true");
        secondCtx.Response.Headers.ETag.ToString().ShouldBe("\"v1\"");
        secondCtx.Response.Headers.Location.ToString().ShouldBe("/api/v1/things/7");
        secondCtx.Response.Body.Position = 0;
        new StreamReader(secondCtx.Response.Body).ReadToEnd().ShouldContain("\"id\":7");
    }

    [Fact]
    public async Task Replay_keeps_a_created_location()
    {
        var store = NewStore();
        var handler = new Handler { Respond = _ => Results.Created("/api/v1/things/9", new { id = 9 }) };

        await RunAsync(Ctx(store), handler);
        var secondCtx = Ctx(store);
        var second = await RunAsync(secondCtx, handler);
        await ((IResult)second!).ExecuteAsync(secondCtx);

        StatusOf(second).ShouldBe(201);
        handler.Calls.ShouldBe(1);
        secondCtx.Response.Headers.Location.ToString().ShouldBe("/api/v1/things/9");
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("body")]
    [InlineData("query")]
    public async Task Different_body_or_query_returns_422_without_echo(string change)
    {
        var store = NewStore();
        var handler = new Handler { Respond = _ => Results.Ok(new { secret = "stored-response-marker" }) };
        await RunAsync(Ctx(store), handler);

        var second = await RunAsync(
            change == "body" ? Ctx(store, body: "{\"a\":2}") : Ctx(store, query: "?x=1"), handler);

        StatusOf(second).ShouldBe(422);
        CodeOf(second).ShouldBe("IDEMPOTENCY_KEY_REUSED");
        var problem = ((ProblemHttpResult)second!).ProblemDetails;
        (problem.Detail ?? string.Empty).ShouldNotContain("stored-response-marker");
        handler.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task Query_order_does_not_change_the_request_hash()
    {
        var store = NewStore();
        var handler = new Handler();
        await RunAsync(Ctx(store, query: "?a=1&b=2"), handler);

        var second = await RunAsync(Ctx(store, query: "?b=2&a=1"), handler);

        StatusOf(second).ShouldBe(200);
        handler.Calls.ShouldBe(1);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Replay_from_other_caller_executes_independently()
    {
        var store = NewStore();
        var handler = new Handler();

        await RunAsync(Ctx(store, sid: "S-1-5-21-1"), handler);
        var other = Ctx(store, sid: "S-1-5-21-2");
        await RunAsync(other, handler);

        handler.Calls.ShouldBe(2);
        other.Response.Headers.ContainsKey("Idempotent-Replayed").ShouldBeFalse();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Replay_from_other_tenant_executes_independently()
    {
        var store = NewStore();
        var handler = new Handler();

        await RunAsync(Ctx(store, tenant: "tenant_a"), handler);
        await RunAsync(Ctx(store, tenant: "tenant_b"), handler);

        handler.Calls.ShouldBe(2);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("PUT", "/api/v1/things")]
    [InlineData("POST", "/api/v1/other")]
    public async Task Same_key_other_path_or_method_executes_independently(string method, string path)
    {
        var store = NewStore();
        var handler = new Handler();

        await RunAsync(Ctx(store), handler);
        await RunAsync(Ctx(store, method: method, path: path), handler);

        handler.Calls.ShouldBe(2);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task A_user_sid_and_a_client_id_never_share_a_scope()
    {
        var store = NewStore();
        var handler = new Handler();

        await RunAsync(Ctx(store, sid: "client:abc"), handler);
        await RunAsync(Ctx(store, sid: null, clientId: "abc"), handler);

        handler.Calls.ShouldBe(2);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Missing_tenant_or_principal_fails_closed()
    {
        var spy = new SpyStore(NewStore());
        var handler = new Handler();

        var noTenant = await RunAsync(Ctx(spy, withTenant: false), handler);
        var noPrincipal = await RunAsync(Ctx(spy, sid: null), handler);

        StatusOf(noTenant).ShouldBe(403);
        StatusOf(noPrincipal).ShouldBe(403);
        handler.Calls.ShouldBe(0);
        spy.Sets.ShouldBeEmpty();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Concurrent_duplicate_returns_409_and_runs_handler_once()
    {
        var store = NewStore();
        var release = new TaskCompletionSource();
        var entered = new TaskCompletionSource();
        var handler = new Handler
        {
            Gate = () =>
            {
                entered.TrySetResult();
                return release.Task;
            }
        };

        var firstTask = RunAsync(Ctx(store), handler);
        await entered.Task;
        var second = await RunAsync(Ctx(store), handler);
        release.SetResult();
        var first = await firstTask;

        StatusOf(second).ShouldBe(409);
        CodeOf(second).ShouldBe("CONFLICT");
        StatusOf(first).ShouldBe(200);
        handler.Calls.ShouldBe(1);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("status")]
    [InlineData("exception")]
    [InlineData("cancel")]
    public async Task Non_2xx_and_exception_release_key(string failure)
    {
        var store = NewStore();
        var handler = new Handler
        {
            Respond = _ => failure switch
            {
                "status" => Results.BadRequest(new { error = "x" }),
                "exception" => throw new InvalidOperationException("boom"),
                _ => throw new OperationCanceledException()
            }
        };

        if (failure == "status")
        {
            StatusOf(await RunAsync(Ctx(store), handler)).ShouldBe(400);
        }
        else
        {
            await Should.ThrowAsync<Exception>(() => RunAsync(Ctx(store), handler));
        }

        handler.Respond = _ => Results.Ok(new { ok = true });
        var retry = await RunAsync(Ctx(store), handler);

        StatusOf(retry).ShouldBe(200);
        handler.Calls.ShouldBe(2);
    }

    [Fact]
    public async Task A_stored_204_replays_as_204_and_the_handler_runs_once()
    {
        var store = NewStore();
        var handler = new Handler { Respond = _ => Results.NoContent() };

        var first = await RunAsync(Ctx(store), handler);
        var replayCtx = Ctx(store);
        var replay = await RunAsync(replayCtx, handler);

        StatusOf(first).ShouldBe(204);
        StatusOf(replay).ShouldBe(204);
        replayCtx.Response.Headers["Idempotent-Replayed"].ToString().ShouldBe("true");
        handler.Calls.ShouldBe(1);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task A_cancelled_handler_releases_the_key_for_reuse()
    {
        var store = NewStore();
        var handler = new Handler { Respond = _ => throw new OperationCanceledException() };

        await Should.ThrowAsync<OperationCanceledException>(() => RunAsync(Ctx(store), handler));
        handler.Respond = _ => Results.Ok(new { ok = true });
        var retry = await RunAsync(Ctx(store), handler);
        var replay = await RunAsync(Ctx(store), handler);

        StatusOf(retry).ShouldBe(200);
        StatusOf(replay).ShouldBe(200);
        handler.Calls.ShouldBe(2);
    }

    // Pins which result types are stored (second call replays, handler runs once) and which are not (handler runs twice).
    [Theory]
    [InlineData("ok", true, 200)]
    [InlineData("json-default-status", true, 200)]
    [InlineData("content-default-status", true, 200)]
    [InlineData("created", true, 201)]
    [InlineData("accepted", true, 202)]
    [InlineData("no-content", true, 204)]
    [InlineData("plain-object", true, 200)]
    [InlineData("bad-request", false, 400)]
    [InlineData("server-error", false, 500)]
    [InlineData("file", false, 200)]
    [InlineData("redirect", false, 302)]
    public async Task Supported_result_types_are_pinned(string kind, bool stored, int status)
    {
        var store = NewStore();
        var handler = new Handler
        {
            Respond = _ => kind switch
            {
                "ok" => Results.Ok(new { id = 1 }),
                "json-default-status" => Results.Json(new { id = 1 }),
                "content-default-status" => Results.Content("{\"id\":1}", "application/json"),
                "created" => Results.Created("/x/1", new { id = 1 }),
                "accepted" => Results.Accepted("/x/1", new { id = 1 }),
                "no-content" => Results.NoContent(),
                "plain-object" => new { id = 1 },
                "bad-request" => Results.BadRequest(),
                "server-error" => Results.StatusCode(500),
                "file" => Results.File([1, 2, 3]),
                _ => Results.Redirect("/elsewhere")
            }
        };

        await RunAsync(Ctx(store), handler);
        var replayCtx = Ctx(store);
        var second = await RunAsync(replayCtx, handler);

        handler.Calls.ShouldBe(stored ? 1 : 2);
        replayCtx.Response.Headers.ContainsKey("Idempotent-Replayed").ShouldBe(stored);
        if (stored)
        {
            StatusOf(second).ShouldBe(status);
        }
    }

    [Fact]
    public async Task A_stored_content_result_replays_its_content_type()
    {
        var store = NewStore();
        var handler = new Handler { Respond = _ => Results.Content("plain text", "text/plain") };
        await RunAsync(Ctx(store), handler);

        var replayCtx = Ctx(store);
        var replay = await RunAsync(replayCtx, handler);
        await ((IResult)replay!).ExecuteAsync(replayCtx);

        replayCtx.Response.ContentType.ShouldStartWith("text/plain");
        handler.Calls.ShouldBe(1);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Dry_run_is_never_stored_or_replayed()
    {
        var spy = new SpyStore(NewStore());
        var handler = new Handler();

        await RunAsync(Ctx(spy, query: "?dryRun=true"), handler);
        var second = Ctx(spy, query: "?dryRun=true");
        await RunAsync(second, handler);

        handler.Calls.ShouldBe(2);
        spy.Sets.ShouldBeEmpty();
        second.Response.Headers.ContainsKey("Idempotent-Replayed").ShouldBeFalse();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Invalid_dry_run_value_returns_400_before_a_key_is_reserved()
    {
        var spy = new SpyStore(NewStore());
        var handler = new Handler();

        var result = await RunAsync(Ctx(spy, query: "?dryRun=yes"), handler);

        StatusOf(result).ShouldBe(400);
        handler.Calls.ShouldBe(0);
        spy.Sets.ShouldBeEmpty();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Oversized_response_is_not_stored_and_key_released()
    {
        var store = NewStore();
        var handler = new Handler { Respond = _ => Results.Ok(new string('x', IdempotentResponses.MaxStoredBodyBytes + 10)) };

        var first = await RunAsync(Ctx(store), handler);
        var second = await RunAsync(Ctx(store), handler);

        StatusOf(first).ShouldBe(200);
        StatusOf(second).ShouldBe(200);
        handler.Calls.ShouldBe(2);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Only_allowed_headers_are_stored()
    {
        var store = NewStore();
        var handler = new Handler
        {
            Respond = c =>
            {
                c.Response.Headers.ETag = "\"v2\"";
                c.Response.Headers.SetCookie = "session=secret";
                c.Response.Headers["X-Internal"] = "internal";
                c.Response.Headers.Authorization = "Bearer leaked";
                return Results.Ok(new { id = 1 });
            }
        };
        await RunAsync(Ctx(store), handler);

        var replayCtx = Ctx(store);
        await RunAsync(replayCtx, handler);

        handler.Calls.ShouldBe(1);
        replayCtx.Response.Headers.ETag.ToString().ShouldBe("\"v2\"");
        replayCtx.Response.Headers.ContainsKey("Set-Cookie").ShouldBeFalse();
        replayCtx.Response.Headers.ContainsKey("X-Internal").ShouldBeFalse();
        replayCtx.Response.Headers.ContainsKey("Authorization").ShouldBeFalse();
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("has space")]
    [InlineData("umlaut-ä")]
    [InlineData("ctl-\u0001")]
    [InlineData("semi;colon")]
    [InlineData("TOO_LONG")]
    [InlineData("MULTI")]
    public async Task Key_with_invalid_charset_or_length_or_multiple_headers_is_rejected(string key)
    {
        var spy = new SpyStore(NewStore());
        var handler = new Handler();
        var ctx = Ctx(spy, key: null);
        ctx.Request.Headers[IdempotentResponses.HeaderName] = key switch
        {
            "TOO_LONG" => new string('a', IdempotentResponses.MaxKeyLength + 1),
            "MULTI" => new Microsoft.Extensions.Primitives.StringValues(["a", "b"]),
            _ => key
        };

        var result = await RunAsync(ctx, handler);

        StatusOf(result).ShouldBe(key == "MULTI" ? 400 : 428);
        handler.Calls.ShouldBe(0);
        spy.Sets.ShouldBeEmpty();
    }

    [Fact]
    public async Task Maximum_length_key_with_all_allowed_characters_is_accepted()
    {
        var handler = new Handler();
        var allowed = "Az09._:~=+/-";
        var key = string.Concat(Enumerable.Repeat(allowed, 30))[..IdempotentResponses.MaxKeyLength];

        var result = await RunAsync(Ctx(NewStore(), key: key), handler);

        StatusOf(result).ShouldBe(200);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Store_cap_refuses_new_reservations()
    {
        var store = NewStore(max: 1);
        var handler = new Handler();

        var first = await RunAsync(Ctx(store, key: "key-a"), handler);
        var refused = await RunAsync(Ctx(store, key: "key-b"), handler);
        var replay = await RunAsync(Ctx(store, key: "key-a"), handler);

        StatusOf(first).ShouldBe(200);
        StatusOf(refused).ShouldBe(429);
        StatusOf(replay).ShouldBe(200);
        handler.Calls.ShouldBe(1);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Oversized_body_returns_413_and_is_not_buffered_beyond_limit()
    {
        var store = NewStore();
        var handler = new Handler();
        var ctx = Ctx(store, body: new string('x', 4096));
        ctx.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(new RequestSizeLimitAttribute(64)), "limited"));

        var result = await RunAsync(ctx, handler);

        StatusOf(result).ShouldBe(413);
        handler.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task Missing_store_answers_503()
    {
        var result = await RunAsync(Ctx(store: null), new Handler());

        StatusOf(result).ShouldBe(503);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Replay_after_role_loss_is_blocked_by_route_policy()
    {
        var handlerCalls = 0;
        using var host = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.ConfigureServices(services =>
                {
                    services.AddLogging();
                    services.AddRouting();
                    services.AddSingleton<IIdempotencyStore>(new InMemoryIdempotencyStore());
                    services.AddAuthentication("TestHeader")
                        .AddScheme<AuthenticationSchemeOptions, HeaderAuthHandler>("TestHeader", _ => { });
                    services.AddAuthorizationBuilder().AddPolicy("Writer", p => p.RequireRole("Writer"));
                });
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseAuthentication();
                    app.UseAuthorization();
                    app.Use(IdempotencyKeyEndpointFilter.EnableRequestBufferingAsync);
                    app.Use((context, next) =>
                    {
                        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
                        {
                            UserSid = new Sid("S-1-5-21-9"),
                            TenantId = new TenantId("tenant_a"),
                            GroupSids = new HashSet<Sid>(),
                            TenantRoles = new HashSet<string>(),
                            ClusterRoles = new HashSet<string>(),
                            AuthenticationScheme = "Bearer",
                            GroupResolutionStatus = GroupResolutionStatus.Complete
                        };
                        return next(context);
                    });
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapPost("/things", async (HttpContext c) =>
                            {
                                Interlocked.Increment(ref handlerCalls);
                                using var reader = new StreamReader(c.Request.Body);
                                return Results.Ok(new { echoed = await reader.ReadToEndAsync() });
                            })
                            .RequireAuthorization("Writer")
                            .WithRequestBodyLimit(64)
                            .WithIdempotencyKey();
                    });
                });
            })
            .Start();
        var client = host.GetTestClient();

        HttpRequestMessage Request(bool writer, string body = "{\"a\":1}")
        {
            var req = new HttpRequestMessage(HttpMethod.Post, "/things") { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            req.Headers.Add("Idempotency-Key", "role-key");
            if (writer)
            {
                req.Headers.Add("X-Test-Role", "Writer");
            }

            return req;
        }

        using var first = await client.SendAsync(Request(writer: true));
        using var replay = await client.SendAsync(Request(writer: true));
        using var afterRoleLoss = await client.SendAsync(Request(writer: false));
        using var tooBig = await client.SendAsync(Request(writer: true, body: new string('x', 4096)));

        first.StatusCode.ShouldBe(HttpStatusCode.OK);
        replay.StatusCode.ShouldBe(HttpStatusCode.OK);
        replay.Headers.Contains("Idempotent-Replayed").ShouldBeTrue();
        (await replay.Content.ReadAsStringAsync()).ShouldContain("echoed");
        afterRoleLoss.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        tooBig.StatusCode.ShouldBe(HttpStatusCode.RequestEntityTooLarge);
        handlerCalls.ShouldBe(1);
    }

    private sealed class HeaderAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var claims = new List<Claim> { new(ClaimTypes.Name, "tester") };
            if (Request.Headers.TryGetValue("X-Test-Role", out var role))
            {
                claims.Add(new Claim(ClaimTypes.Role, role.ToString()));
            }

            var identity = new ClaimsIdentity(claims, "TestHeader");
            return Task.FromResult(AuthenticateResult.Success(
                new AuthenticationTicket(new ClaimsPrincipal(identity), "TestHeader")));
        }
    }
}
