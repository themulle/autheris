namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class PostAuthSidForbiddenRateLimitAndAuditTests
{
    private sealed class ManualTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _utcNow = initialUtc;
        public override DateTimeOffset GetUtcNow() => _utcNow;
        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }

    private sealed class RecordingAuditRepository : IAuditLogRepository
    {
        private readonly List<AuditLogEntry> _entries = [];
        private readonly object _lock = new();

        public IReadOnlyList<AuditLogEntry> Snapshot()
        {
            lock (_lock)
            {
                return [.. _entries];
            }
        }

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            lock (_lock)
            {
                _entries.Add(entry);
            }
            return Task.CompletedTask;
        }

        public Task RecordAuditEventAsync(AuditLogEntry entry, DbTransaction existingTx, CancellationToken ct = default)
            => RecordAuditEventAsync(entry, ct);

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<AuditLogEntry>>(Snapshot());

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null,
            Sid? actorSid = null,
            DateTimeOffset? since = null,
            int limit = 1000,
            CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<AuditLogEntry>>(Snapshot());

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default) => Task.FromResult(true);

        public Task<Autheris.Application.Governance.Paging.AuditLogPage> QueryAuditLogPageAsync(Autheris.Application.Governance.Paging.AuditLogPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class HeaderAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.TryGetValue("X-Test-Sid", out var sidValues) || string.IsNullOrWhiteSpace(sidValues.ToString()))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            var claims = new List<Claim>
            {
                new(ClaimTypes.PrimarySid, sidValues.ToString()),
                new("sid", sidValues.ToString()),
                new("tid", Request.Headers.TryGetValue("X-Test-Tenant", out var tid) ? tid.ToString() : "tenant-alpha")
            };

            if (string.Equals(Request.Headers["X-Test-ReadOnly"].ToString(), "true", StringComparison.OrdinalIgnoreCase))
            {
                claims.Add(new Claim(
                    Autheris.Domain.Security.TokenAccessScope.ClaimType,
                    Autheris.Domain.Security.TokenAccessScope.ReadOnlyValue,
                    ClaimValueTypes.String,
                    Autheris.Domain.Security.TokenAccessScope.Issuer));
            }

            var identity = new ClaimsIdentity(claims, "TestHeader");
            var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), "TestHeader");
            return Task.FromResult(AuthenticateResult.Success(ticket));
        }
    }

    [Fact]
    public async Task Authenticated403Loop_ThroughAuthorizationAndReadOnlyMiddleware_IsThrottledWith429AndAggregatedInAudit()
    {
        var auditRepo = new RecordingAuditRepository();
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var gatewayOptions = new GatewayOptions
        {
            RateLimiting = new RateLimitingOptions
            {
                PostAuthSidRateLimit = new PostAuthSidRateLimitOptions
                {
                    TokenBucketCapacity = 3,
                    TokensPerSecond = 1
                }
            }
        };

        using var host = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddSingleton<TimeProvider>(clock);
                    services.AddSingleton(Options.Create(gatewayOptions));
                    services.AddSingleton<IAuditLogRepository>(auditRepo);
                    services.AddSingleton<IRateLimiterService>(new InMemoryRateLimiterService(timeProvider: clock));
                    services.AddSingleton<IAuthFailureAggregator>(sp => new AuthFailureAggregator(
                        sp.GetRequiredService<IAuditLogRepository>(),
                        sp.GetRequiredService<IOptions<GatewayOptions>>(),
                        NullLogger<AuthFailureAggregator>.Instance,
                        timeProvider: clock));
                    services.AddScoped<IAuditWriter, AuditWriter>();
                    services.AddScoped<AuditContext>();
                    services.AddAuthentication("TestHeader")
                        .AddScheme<AuthenticationSchemeOptions, HeaderAuthHandler>("TestHeader", _ => { });
                    services.AddAuthorizationBuilder()
                        .AddPolicy("AdminOnly", policy => policy.RequireRole("ClusterAdmin"));
                });
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseMiddleware<AccessAuditMiddleware>();
                    app.UseAuthentication();
                    app.UseMiddleware<PostAuthSidRateLimitingMiddleware>();
                    app.UseMiddleware<ReadOnlyTokenMiddleware>(new PathString("/graphql"), new PathString("/mcp"));
                    app.UseAuthorization();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapGet("/api/v1/admin/secret", () => Results.Ok(new { secret = true }))
                            .RequireAuthorization("AdminOnly");
                        endpoints.MapPost("/api/v1/write-data", () => Results.Ok(new { written = true }))
                            .AllowAnonymous();
                    });
                });
            })
            .Start();

        var client = host.GetTestClient();

        // 1. Authenticated user hits Authorization 403 loop beyond SID bucket capacity (3).
        var adminLoopStatuses = new List<HttpStatusCode>();
        for (var i = 0; i < 8; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/admin/secret");
            req.Headers.Add("X-Test-Sid", "S-1-5-21-FLOOD-AUTHZ");
            using var resp = await client.SendAsync(req);
            adminLoopStatuses.Add(resp.StatusCode);
        }

        adminLoopStatuses.Count(s => s == HttpStatusCode.Forbidden).ShouldBe(3);
        adminLoopStatuses.Count(s => s == HttpStatusCode.TooManyRequests).ShouldBe(5);

        // 2. Read-only token hitting disallowed POST route also hits PostAuthSidRateLimitingMiddleware before ReadOnlyTokenMiddleware.
        var readOnlyStatuses = new List<HttpStatusCode>();
        for (var i = 0; i < 6; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/write-data");
            req.Headers.Add("X-Test-Sid", "S-1-5-21-FLOOD-RO");
            req.Headers.Add("X-Test-ReadOnly", "true");
            using var resp = await client.SendAsync(req);
            readOnlyStatuses.Add(resp.StatusCode);
        }

        readOnlyStatuses.Count(s => s == HttpStatusCode.Forbidden).ShouldBe(3);
        readOnlyStatuses.Count(s => s == HttpStatusCode.TooManyRequests).ShouldBe(3);

        // Audit rows during loop: only 1 403 row per (actor, path, minute) and 1 429 row per sourceIp (not 8 + 6 = 14 rows).
        var beforeFlush = auditRepo.Snapshot();
        beforeFlush.Count(e => e.EventType == AuditEventTypes.AuthzEndpointDenied).ShouldBe(2);
        beforeFlush.Count(e => e.EventType == AuditEventTypes.RateLimitExceeded).ShouldBe(1);

        // Flushing emits aggregated summary rows capturing suppressed denials.
        var aggregator = host.Services.GetRequiredService<IAuthFailureAggregator>();
        await aggregator.FlushAsync();

        var afterFlush = auditRepo.Snapshot();
        afterFlush.ShouldContain(e =>
            e.EventType == AuditEventTypes.AuthzEndpointDenied &&
            e.ActorSid.Value == "S-1-5-21-FLOOD-AUTHZ" &&
            e.DetailsJson.Contains("\"totalDenialsInWindow\":3") &&
            e.DetailsJson.Contains("\"suppressedDenialsInWindow\":2"));
    }

    [Fact]
    public async Task AuthFailureAggregator_RecordForbiddenAsync_AggregatesByActorPathAndMinute()
    {
        var repo = new RecordingAuditRepository();
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 6, 1, 14, 10, 0, TimeSpan.Zero));
        var aggregator = new AuthFailureAggregator(
            repo,
            Options.Create(new GatewayOptions()),
            NullLogger<AuthFailureAggregator>.Instance,
            timeProvider: clock);

        static AuditLogEntry BuildForbiddenEntry(string sid, string path) => new()
        {
            EventType = AuditEventTypes.AuthzEndpointDenied,
            ActorSid = new Sid(sid),
            TargetTable = path,
            Decision = "DENY",
            TraceId = "trace-1",
            DetailsJson = $"{{\"path\":\"{path}\",\"statusCode\":403}}"
        };

        // 20 identical 403s within the same (actor, path, minute) emit only 1 immediate row.
        for (var i = 0; i < 20; i++)
        {
            await aggregator.RecordForbiddenAsync(BuildForbiddenEntry("S-1-5-21-A", "/api/v1/admin"), "/api/v1/admin", 403, "192.0.2.1");
        }
        repo.Snapshot().Count.ShouldBe(1);

        // Different path creates an independent bucket and emits immediately.
        await aggregator.RecordForbiddenAsync(BuildForbiddenEntry("S-1-5-21-A", "/api/v1/secrets"), "/api/v1/secrets", 403, "192.0.2.1");
        repo.Snapshot().Count.ShouldBe(2);

        // Different actor creates an independent bucket and emits immediately.
        await aggregator.RecordForbiddenAsync(BuildForbiddenEntry("S-1-5-21-B", "/api/v1/admin"), "/api/v1/admin", 403, "192.0.2.1");
        repo.Snapshot().Count.ShouldBe(3);

        // Advancing to next minute opens a new bucket for S-1-5-21-A on /api/v1/admin.
        clock.Advance(TimeSpan.FromSeconds(61));
        await aggregator.RecordForbiddenAsync(BuildForbiddenEntry("S-1-5-21-A", "/api/v1/admin"), "/api/v1/admin", 403, "192.0.2.1");
        repo.Snapshot().Count.ShouldBe(4);

        // Flush writes exactly 1 aggregated summary for the 20-hit bucket; single-hit buckets emit nothing extra.
        await aggregator.FlushAsync();
        var entries = repo.Snapshot();
        entries.Count.ShouldBe(5);
        var summary = entries[^1];
        summary.ActorSid.Value.ShouldBe("S-1-5-21-A");
        summary.DetailsJson.ShouldContain("\"totalDenialsInWindow\":20");
        summary.DetailsJson.ShouldContain("\"suppressedDenialsInWindow\":19");
    }
}
