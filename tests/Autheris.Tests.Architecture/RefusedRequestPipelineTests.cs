namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

/// <summary>
/// Runs the composed production pipeline (middleware order, routing and endpoints as the host maps them) for every point that answers a
/// request early: each request is charged to a rate limit budget, an exhausted budget answers 429, and refused anonymous
/// requests write one audit row and one summary, however many different paths they name. Writer and aggregator are the registered ones.
/// </summary>
[Collection("HostStartupSequential")]
[Trait("Category", "Security")]
public sealed class RefusedRequestPipelineTests : IAsyncLifetime
{
    private const int Requests = 12;
    private const string KnownSid = "S-1-5-21-100-200-300-1001";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "autheris-pipeline-" + Guid.NewGuid().ToString("N"));
    private readonly CountingLimiter _limiter = new();
    private readonly RecordingStore _store = new();
    private WebApplication _app = null!;
    private RequestDelegate _pipeline = null!;

    /// <summary>Method, path template ({0} varies), X-Tenant-ID, bearer token, expected status, an anonymous caller.</summary>
    public static TheoryData<string, string, bool, string?, int, bool> EarlyExits => new()
    {
        { "GET", "/api/v1/data/a/b/c{0}?tenant=1", false, "unknown", 400, true },
        { "GET", "/api/v1/data/a/b/c{0}?tenant=1", false, null, 400, true },
        { "GET", "/api/v1/data/a/b/c{0}", true, "unknown", 400, true },
        { "GET", "/api/v1/data/a/b/c{0}", true, null, 400, true },
        { "GET", "/api/v1/data/a/b/c{0}", false, "unknown", 401, true },
        { "GET", "/api/v1/data/a/b/c{0}", false, "authentication-error", 500, true },
        { "GET", "/no-such-route/{0}", false, "unknown", 404, true },
        { "GET", "/no-such-route/{0}?tenant=1", false, "unknown", 400, true },
        { "GET", "/.well-known/oauth-protected-resource/mcp", false, "unknown", 200, true },
        { "GET", "/.well-known/oauth-protected-resource/mcp", false, null, 200, true },
        { "GET", "/scim/v2/workforce-entra/Users/{0}", false, "unknown", 401, true },
        { "POST", "/api/v1/webhooks/dbt-cloud", false, null, 404, true },
        { "POST", "/api/v1/webhooks/dbt-cloud", false, "unknown", 404, true },
        { "GET", "/api/v1/data/a/b/c{0}", false, "revoked", 401, false },
        { "GET", "/api/v1/data/a/b/c{0}", false, "revocation-unavailable", 503, false },
        { "GET", "/api/v1/data/a/b/c{0}", false, "without-sid", 401, false },
        { "GET", "/api/v1/data/a/b/c{0}?tenant=1", false, "known", 400, false },
        { "GET", "/scim/v2/workforce-entra/Users/{0}?tenant=1", false, "known", 400, false },
        { "GET", "/metrics?tenant=1", false, "known", 400, false },
        { "GET", "/no-such-route/{0}", false, "known", 404, false }
    };

    [Theory]
    [MemberData(nameof(EarlyExits))]
    public async Task RefusedRequest_IsCharged_AndNeverARequiredAuditRowForAnonymousCallers(
        string method, string path, bool tenantHeader, string? token, int status, bool anonymous)
    {
        for (var i = 0; i < Requests; i++)
        {
            (await SendAsync(method, string.Format(System.Globalization.CultureInfo.InvariantCulture, path, i), tenantHeader, token)).ShouldBe(status);
        }

        _limiter.Charges.ShouldBe(Requests);
        if (anonymous && status < 500)
        {
            _store.Rows.Count.ShouldBeLessThanOrEqualTo(1);
            await _app.Services.GetRequiredService<IAuthFailureAggregator>().FlushAsync();
            _store.Rows.Count.ShouldBeLessThanOrEqualTo(2);
            _store.Rows.ShouldAllBe(e => e.Decision == "DENY");
        }
    }

    [Theory]
    [InlineData("/api/v1/data/a/b/c?tenant=1", false)]
    [InlineData("/api/v1/data/a/b/c", true)]
    [InlineData("/scim/v2/workforce-entra/Users/1?tenant=1", false)]
    public async Task RefusedTenantSelector_OfAKnownCaller_IsADenialOfThatCaller(string path, bool tenantHeader)
    {
        (await SendAsync("GET", path, tenantHeader, "known")).ShouldBe(StatusCodes.Status400BadRequest);

        var row = _store.Rows.ShouldHaveSingleItem();
        row.Decision.ShouldBe("DENY");
        row.EventType.ShouldBe(AuditEventTypes.AuthzEndpointDenied);
        row.ActorSid.Value.ShouldBe(KnownSid);
        row.DetailsJson.ShouldNotBeNull().ShouldContain("TENANT_SELECTOR_REJECTED");
    }

    /// <summary>Repeated refusals of one caller are one row and one summary, also when each request names another path.</summary>
    [Fact]
    public async Task RefusedTenantSelectors_OfAKnownCaller_AreCounted()
    {
        for (var i = 0; i < Requests; i++)
        {
            await SendAsync("GET", $"/api/v1/data/a/b/c{i}?tenant=1", tenantHeader: false, "known");
        }

        await _app.Services.GetRequiredService<IAuthFailureAggregator>().FlushAsync();

        _store.Rows.Count.ShouldBe(2);
        _store.Rows.ShouldAllBe(static e => e.Decision == "DENY" && e.ActorSid.Value == KnownSid);
        _store.Rows.Last().DetailsJson.ShouldNotBeNull().ShouldContain($"\"totalDenialsInWindow\":{Requests}");
    }

    [Theory]
    [InlineData(100, "false")]
    [InlineData(101, "true")]
    public async Task Summary_SaysWhenItCountedNotEverySource(int sources, string more)
    {
        for (var i = 0; i < sources; i++)
        {
            await SendAsync("GET", "/api/v1/data/a/b/c?tenant=1", tenantHeader: false, token: null, $"192.0.2.{i + 1}");
            await SendAsync("GET", "/api/v1/data/a/b/c?tenant=1", tenantHeader: false, token: null, "192.0.2.1");
        }

        await _app.Services.GetRequiredService<IAuthFailureAggregator>().FlushAsync();

        _store.Rows.Last().DetailsJson.ShouldNotBeNull().ShouldContain($"\"distinctSources\":100,\"moreSources\":{more}");
    }

    [Fact]
    public async Task RefusedAnonymousRequests_KeepStatusAndNumberOfSourcesInTheSummary()
    {
        foreach (var address in new[] { "192.0.2.7", "192.0.2.8", "192.0.2.7" })
        {
            await SendAsync("GET", "/api/v1/data/a/b/c?tenant=1", tenantHeader: false, token: null, address);
        }

        await _app.Services.GetRequiredService<IAuthFailureAggregator>().FlushAsync();

        _store.Rows.Count.ShouldBe(2);
        var summary = _store.Rows.Last().DetailsJson.ShouldNotBeNull();
        summary.ShouldContain("\"totalDenialsInWindow\":3");
        summary.ShouldContain("\"statusCode\":400");
        summary.ShouldContain("\"distinctSources\":2");
    }

    [Theory]
    [MemberData(nameof(EarlyExits))]
    public async Task ExhaustedBudget_Answers429_AtEveryEarlyExit(
        string method, string path, bool tenantHeader, string? token, int status, bool anonymous)
    {
        _ = (status, anonymous);
        _limiter.Allow = false;

        (await SendAsync(method, string.Format(System.Globalization.CultureInfo.InvariantCulture, path, 0), tenantHeader, token))
            .ShouldBe(StatusCodes.Status429TooManyRequests);
    }

    public Task InitializeAsync()
    {
        Directory.CreateDirectory(_root);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Production,
            ContentRootPath = Path.Combine(RepositoryScan.RepoRoot, "src", "Autheris.Api")
        });
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
            ["Gateway:GovernanceDb:ConnectionString"] =
                "Host=127.0.0.1;Port=1;Database=autheris_test;Username=autheris_test;Password=not-a-secret;SSL Mode=VerifyFull;Timeout=1",
            ["Gateway:DataMasking:HmacSecretKeyVaultRef"] = "kv://masking-hmac",
            ["kv://masking-hmac"] = "0123456789012345678901234567890123456789",
            ["Gateway:Audit:ChainAnchorPath"] = Path.Combine(_root, "audit-anchor"),
            ["Gateway:RestApi:BulkStream:SigningKey"] = "test-bulk-stream-signing-key-minimum-32-bytes",
            ["Gateway:Hosting:AllowedHosts:0"] = "gateway.corp.example",
            ["Gateway:Mcp:Enabled"] = "true",
            ["Gateway:Authentication:RequireKerberosOnly"] = "false",
            ["Gateway:Authentication:EntraId:Enabled"] = "true",
            ["Gateway:Authentication:EntraId:TenantId"] = "00000000-0000-0000-0000-000000000001",
            ["Gateway:Authentication:EntraId:ClientId"] = "00000000-0000-0000-0000-000000000002",
            ["Gateway:Authentication:EntraId:AllowedClientIds:0"] = "00000000-0000-0000-0000-000000000003",
            ["Gateway:Authentication:EntraId:Audience"] = "api://autheris-test",
            ["Authentication:Realms:Realms:workforce-entra:Kind"] = "EntraWorkforce",
            ["Authentication:Realms:Realms:workforce-entra:Issuers:0"] = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0",
            ["Authentication:Realms:Realms:workforce-entra:Audiences:0"] = "api://autheris-test",
            ["Authentication:Realms:Realms:workforce-entra:GroupSource"] = "Token",
            ["Authentication:Realms:Realms:workforce-entra:Provisioning"] = "None",
            ["Gateway:State:StateDirectory"] = _root
        });

        using var bootstrapLoggerFactory = LoggerFactory.Create(static _ => { });
        var (gatewayOptions, _) = builder.AddAutherisGateway(bootstrapLoggerFactory);
        builder.Services.AddSingleton<IRateLimiterService>(_limiter);
        builder.Services.AddSingleton<IAuditLogRepository>(_store);
        builder.Services.AddSingleton<ITokenRevocationService>(new TokenStates());
        builder.Services.AddScoped<IAuthenticationService>(static sp => new KnownTokens(ActivatorUtilities.CreateInstance<AuthenticationService>(sp)));

        _app = builder.Build();
        _app.UseRouting();
        _app.UseGatewayPipeline(gatewayOptions);
        _app.MapGatewayEndpoints(gatewayOptions);
        _app.UseEndpoints(static _ => { });
        _pipeline = ((IApplicationBuilder)_app).Build();
        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        Directory.Delete(_root, recursive: true);
    }

    private async Task<int> SendAsync(string method, string pathAndQuery, bool tenantHeader, string? token, string address = "192.0.2.7")
    {
        await using var scope = _app.Services.CreateAsyncScope();
        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        var parts = pathAndQuery.Split('?', 2);
        context.Request.Method = method;
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("gateway.corp.example");
        context.Request.Path = parts[0];
        context.Request.QueryString = parts.Length == 2 ? new QueryString("?" + parts[1]) : QueryString.Empty;
        context.Connection.RemoteIpAddress = IPAddress.Parse(address);
        context.Response.Body = new MemoryStream();
        if (token is not null)
        {
            context.Request.Headers.Authorization = "Bearer " + token;
        }

        if (tenantHeader)
        {
            context.Request.Headers["X-Tenant-ID"] = "1";
        }

        await _pipeline(context);
        return context.Response.StatusCode;
    }

    private static ClaimsPrincipal User(string token)
    {
        List<Claim> claims = [new Claim("jti", token)];
        if (token != "without-sid")
        {
            claims.Add(new Claim(ClaimTypes.PrimarySid, KnownSid));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
    }

    /// <summary>Accepts the named test tokens; every other request goes through the registered schemes.</summary>
    private sealed class KnownTokens(IAuthenticationService inner) : IAuthenticationService
    {
        public Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme)
        {
            var token = context.Request.Headers.Authorization.ToString().Replace("Bearer ", string.Empty, StringComparison.Ordinal);
            return token switch
            {
                "authentication-error" => throw new InvalidOperationException("The identity store does not answer."),
                "known" or "revoked" or "revocation-unavailable" or "without-sid" =>
                    Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(User(token), scheme ?? "Bearer"))),
                _ => inner.AuthenticateAsync(context, scheme)
            };
        }

        public Task ChallengeAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => inner.ChallengeAsync(context, scheme, properties);

        public Task ForbidAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => inner.ForbidAsync(context, scheme, properties);

        public Task SignInAsync(HttpContext context, string? scheme, ClaimsPrincipal principal, AuthenticationProperties? properties) =>
            inner.SignInAsync(context, scheme, principal, properties);

        public Task SignOutAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) => inner.SignOutAsync(context, scheme, properties);
    }

    private sealed class TokenStates : ITokenRevocationService
    {
        public ValueTask<bool> IsRevokedAsync(ClaimsPrincipal principal, CancellationToken ct = default) => principal.FindFirst("jti")?.Value switch
        {
            "revoked" => new(true),
            "revocation-unavailable" => throw new TokenRevocationUnavailableException(),
            _ => new(false)
        };

        public Task RevokeAsync(string subjectOrJti, DateTimeOffset until, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class CountingLimiter : IRateLimiterService
    {
        private int _charges;

        public bool Allow { get; set; } = true;

        public int Charges => Volatile.Read(ref _charges);

        public Task<RateLimitResult> CheckPreAuthIpAsync(string ip, PreAuthIpRateLimitOptions options, CancellationToken ct = default) => ChargeAsync();

        public Task<RateLimitResult> CheckPostAuthSidAsync(string sid, PostAuthSidRateLimitOptions options, CancellationToken ct = default) => ChargeAsync();

        public Task<CostQuotaResult> CheckCostQuotaAsync(string key, int requestedCost, ClientQuotaPolicy policy, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<CostQuotaResult> ReserveCostQuotaAsync(string key, int reservedCost, ClientQuotaPolicy policy, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<CostQuotaResult> SettleCostQuotaAsync(string key, int reservedCost, int actualCost, ClientQuotaPolicy policy, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<CallerBucketState?> GetBucketStateAsync(string key, ClientQuotaPolicy policy, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<CallerBucketState?> GetBucketStateAsync(string key, CancellationToken ct = default) => throw new NotSupportedException();

        private Task<RateLimitResult> ChargeAsync()
        {
            Interlocked.Increment(ref _charges);
            return Task.FromResult(new RateLimitResult(Allow, Allow ? 0 : 7));
        }
    }

    /// <summary>The audit store below the registered writer and aggregator: what it receives are the rows of the chain.</summary>
    private sealed class RecordingStore : IAuditLogRepository
    {
        public ConcurrentQueue<AuditLogEntry> Rows { get; } = new();

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Rows.Enqueue(entry);
            return Task.CompletedTask;
        }

        public Task RecordAuditEventAsync(AuditLogEntry entry, System.Data.Common.DbTransaction existingTx, CancellationToken ct = default) => RecordAuditEventAsync(entry, ct);

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null, Sid? actorSid = null, DateTimeOffset? since = null, int limit = 1000, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default) => throw new NotSupportedException();

        public Task<Autheris.Application.Governance.Paging.AuditLogPage> QueryAuditLogPageAsync(
            Autheris.Application.Governance.Paging.AuditLogPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<long> GetTableEpochAsync(TableIdentifier table, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<long> IncrementTableEpochAsync(TableIdentifier table, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
