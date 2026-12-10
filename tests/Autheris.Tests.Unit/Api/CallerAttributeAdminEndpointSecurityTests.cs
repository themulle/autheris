namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Identity.Attributes;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Identity.Attributes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class CallerAttributeAdminEndpointSecurityTests
{
    private static readonly TenantId Tenant = CallerAttributeTestSupport.Tenant;

    [Theory]
    [InlineData("appid", "11111111-1111-1111-1111-111111111111", "entra|99999999-9999-9999-9999-999999999999", "11111111-1111-1111-1111-111111111111")]
    [InlineData("azp", "spn-app-azp", "default|spn-oid", "spn-app-azp")]
    [InlineData("client_id", "22222222-2222-2222-2222-222222222222", "entra|other-oid", "22222222-2222-2222-2222-222222222222")]
    [InlineData("appid", "unrelated-client", "default|my-service-app", "my-service-app")]
    public async Task PutServiceSetAsync_AppOnlyPrincipalWithRealmSidAndClientClaim_RefusesSelfWidening(
        string clientClaimType,
        string clientClaimValue,
        string realmPrimarySid,
        string targetApplicationId)
    {
        var repo = new InMemoryCallerAttributeRepository();
        var registry = new InMemoryCallerAttributeRegistry();
        var audit = new InMemoryAuditLogRepository();
        var options = Options.Create(new GatewayOptions { CallerAttributes = CallerAttributeTestSupport.Options() });
        var service = new CallerAttributeAdministrationService(repo, registry, audit, options, TimeProvider.System, []);

        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, realmPrimarySid, ClaimValueTypes.String, IdentityClaimIssuers.Pipeline),
            new("idtyp", "app"),
            new("oid", "99999999-9999-9999-9999-999999999999"),
            new(clientClaimType, clientClaimValue),
            new("tenant_id", Tenant.Value)
        };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));

        var sp = new ServiceCollection()
            .AddLogging()
            .AddAuditWriterOver(audit)
            .BuildServiceProvider();

        var ctx = new DefaultHttpContext { User = principal, RequestServices = sp };
        ctx.Request.Headers.IfNoneMatch = "*";
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid(realmPrimarySid),
            TenantId = Tenant,
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>([nameof(GatewayRole.CallerAttributeApprover)]),
            ClusterRoles = new HashSet<string>([nameof(GatewayRole.GovernanceAdmin)]),
            AuthenticationScheme = "Bearer",
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
        ctx.Request.ContentType = "application/json";
        ctx.Request.Body = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(new
        {
            tenant = Tenant.Value,
            application_id = targetApplicationId,
            attribute = "cost_center",
            values = new[] { "cc-admin" }
        }));
        ctx.Response.Body = new MemoryStream();

        var result = await CallerAttributeAdminEndpoints.PutServiceSetAsync(ctx, service);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        repo.ServiceSetSaves.ShouldBe(0);
    }

    private static string CurrentDefinitionETag() =>
        "\"" + CallerAttributeTestSupport.Definition().ComputeDefinitionHash() + "\"";

    [Fact]
    public async Task Stale_if_match_returns_412_without_write_or_audit()
    {
        var run = await PutDefinitionAsync(ifMatch: "\"" + new string('a', 64) + "\"", allowed: true);

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
        run.Repository.DefinitionSaves.ShouldBe(0);
        run.Audit.Entries.ShouldBeEmpty();
        run.Context.Response.Headers.ETag.ToString().ShouldBeEmpty();
    }

    [Fact]
    public async Task Unauthorized_caller_gets_403_not_412()
    {
        var run = await PutDefinitionAsync(ifMatch: "\"" + new string('a', 64) + "\"", allowed: false);

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        run.Repository.DefinitionSaves.ShouldBe(0);
    }

    [Fact]
    public async Task Precondition_failed_body_contains_no_hash()
    {
        var run = await PutDefinitionAsync(ifMatch: "\"" + new string('a', 64) + "\"", allowed: true);

        var body = run.Body;
        body.ShouldContain("PRECONDITION_FAILED");
        body.ShouldNotContain(CallerAttributeTestSupport.Definition().ComputeDefinitionHash());
        body.ShouldNotContain(new string('a', 64));
    }

    [Fact]
    public async Task Matching_if_match_returns_new_etag()
    {
        var run = await PutDefinitionAsync(ifMatch: CurrentDefinitionETag(), allowed: true, description: "v2");

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        run.Repository.DefinitionSaves.ShouldBe(1);
        var etag = run.Context.Response.Headers.ETag.ToString();
        etag.ShouldNotBeEmpty();
        etag.ShouldNotBe(CurrentDefinitionETag());
        run.Body.ShouldContain(etag.Trim('"'));
    }

    [Fact]
    public async Task Concurrent_writer_between_load_and_save_returns_412()
    {
        // The If-Match matches the snapshot the service loaded, but another writer committed before this save: the store refuses it.
        var run = await PutDefinitionAsync(ifMatch: CurrentDefinitionETag(), allowed: true, description: "v2", liveHashAtSave: new string('b', 64));

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
        run.Repository.DefinitionSaves.ShouldBe(0);
        run.Audit.Entries.ShouldBeEmpty();
        run.Body.ShouldNotContain(new string('b', 64));
    }

    [Fact]
    public async Task Malformed_if_match_returns_412_and_no_write()
    {
        var run = await PutDefinitionAsync(ifMatch: "not-quoted", allowed: true);

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
        run.Repository.DefinitionSaves.ShouldBe(0);
    }

    [Fact]
    public async Task Absent_if_match_returns_428_without_write()
    {
        var run = await PutDefinitionAsync(ifMatch: null, allowed: true, description: "v3");

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status428PreconditionRequired);
        run.Body.ShouldContain("PRECONDITION_REQUIRED");
        run.Repository.DefinitionSaves.ShouldBe(0);
    }

    [Fact]
    public async Task DryRun_writes_nothing_and_needs_same_authorization()
    {
        var preview = await PutDefinitionAsync(ifMatch: "*", allowed: true, description: "v2", query: "?dryRun=true");
        var denied = await PutDefinitionAsync(ifMatch: null, allowed: false, description: "v2", query: "?dryRun=true");
        var stale = await PutDefinitionAsync(ifMatch: "\"" + new string('a', 64) + "\"", allowed: true, query: "?dryRun=true");

        preview.Context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        preview.Repository.DefinitionSaves.ShouldBe(0);
        preview.Audit.Entries.ShouldBeEmpty();
        denied.Context.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        stale.Context.Response.StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
        stale.Repository.DefinitionSaves.ShouldBe(0);
    }

    [Theory]
    [InlineData("?dryRun=yes")]
    [InlineData("?dryRun=true&dryRun=false")]
    public async Task Invalid_dryRun_returns_400_and_never_applies(string query)
    {
        var run = await PutDefinitionAsync(ifMatch: null, allowed: true, description: "v2", query: query);

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        run.Repository.DefinitionSaves.ShouldBe(0);
    }

    private static async Task<PutRun> PutDefinitionAsync(string? ifMatch, bool allowed, string description = "v1", string? liveHashAtSave = null, string query = "")
    {
        var repo = new StoredRepository(CallerAttributeTestSupport.Definition() with { Status = FilterApprovalStatus.Active }) { LiveHashAtSave = liveHashAtSave };
        var audit = new InMemoryAuditLogRepository();
        var options = Options.Create(new GatewayOptions { CallerAttributes = CallerAttributeTestSupport.Options() });
        var service = new CallerAttributeAdministrationService(repo, new InMemoryCallerAttributeRegistry(), audit, options, TimeProvider.System, []);
        var sp = new ServiceCollection().AddLogging().AddAuditWriterOver(audit).BuildServiceProvider();
        const string sid = "S-1-5-21-1-2-3-1001";
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, sid, ClaimValueTypes.String, IdentityClaimIssuers.Pipeline), new Claim("tenant_id", Tenant.Value)], "Bearer"));
        var ctx = new DefaultHttpContext { User = principal, RequestServices = sp };
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid(sid),
            TenantId = Tenant,
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(allowed ? [nameof(GatewayRole.CallerAttributeApprover)] : []),
            ClusterRoles = new HashSet<string>(allowed ? [nameof(GatewayRole.GovernanceAdmin)] : []),
            AuthenticationScheme = "Bearer",
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
        if (ifMatch is not null)
        {
            ctx.Request.Headers.IfMatch = ifMatch;
        }

        ctx.Request.QueryString = new QueryString(query);
        ctx.Request.ContentType = "application/json";
        ctx.Request.Body = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(new
        {
            tenant = Tenant.Value,
            value_type = "Text",
            cardinality = "List",
            max_values = 50,
            ttl_seconds = 60,
            provider = new { kind = "claims", config = new Dictionary<string, string> { ["claim"] = "department" } },
            description
        }));
        ctx.Response.Body = new MemoryStream();

        var result = await CallerAttributeAdminEndpoints.PutDefinitionAsync("cost_center", ctx, service);
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        var text = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        return new PutRun(ctx, repo, audit, text);
    }

    private sealed record PutRun(DefaultHttpContext Context, StoredRepository Repository, InMemoryAuditLogRepository Audit, string Body);

    private sealed class StoredRepository(CallerAttributeDefinition existing) : ICallerAttributeRepository
    {
        public int DefinitionSaves { get; private set; }

        /// <summary>The hash a concurrent writer left in the store after the snapshot was loaded; null means nobody wrote in between.</summary>
        public string? LiveHashAtSave { get; set; }

        public Task<CallerAttributeStoreSnapshot> LoadCallerAttributeSnapshotAsync(CancellationToken ct = default) =>
            Task.FromResult(new CallerAttributeStoreSnapshot(1, [new CallerAttributeRecord(existing, "seed", "seed", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch)], []));

        public Task<long> GetCallerAttributeGenerationAsync(CancellationToken ct = default) => Task.FromResult(1L);

        public Task<CallerAttributeChangeResult> SaveDefinitionAsync(
            CallerAttributeDefinition definition, string actor, DateTimeOffset at, AuditLogEntry? audit = null, IReadOnlyList<string>? expectedHashes = null, CancellationToken ct = default)
        {
            var live = LiveHashAtSave ?? existing.ComputeDefinitionHash();
            if (!Autheris.Application.Common.EntityTagMatch.Matches(expectedHashes, live))
            {
                return Task.FromResult(CallerAttributeChangeResult.PreconditionFailed);
            }

            DefinitionSaves++;
            return Task.FromResult(CallerAttributeChangeResult.Applied);
        }

        public Task<CallerAttributeChangeResult> DeleteDefinitionAsync(
            TenantId tenant, string name, AuditLogEntry? audit = null, CancellationToken ct = default)
        {
            return Task.FromResult(CallerAttributeChangeResult.Applied);
        }

        public Task<CallerAttributeChangeResult> SaveServiceSetAsync(
            TenantId tenant, string applicationId, string attributeName, IReadOnlyList<string> values, string actor, DateTimeOffset at, AuditLogEntry? audit = null, IReadOnlyList<string>? expectedHashes = null, CancellationToken ct = default) =>
            Task.FromResult(CallerAttributeChangeResult.Applied);
    }

    [Fact]
    public async Task LegacyTenantBodyOrQuery_IsNotHonoured()
    {
        // SEC-1625-01: a body or query tenant selects nothing; the request tenant is the only source.
        var repo = new InMemoryCallerAttributeRepository();
        var options = Options.Create(new GatewayOptions { CallerAttributes = CallerAttributeTestSupport.Options() });
        var service = new CallerAttributeAdministrationService(repo, new InMemoryCallerAttributeRegistry(), new InMemoryAuditLogRepository(), options, TimeProvider.System, []);

        DefaultHttpContext Ctx(object? body, string? query)
        {
            var ctx = new DefaultHttpContext
            {
                RequestServices = new ServiceCollection().AddLogging().AddAuditWriterOver(new InMemoryAuditLogRepository()).BuildServiceProvider()
            };
            ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
            {
                UserSid = new Sid("S-1-5-21-1-1"),
                TenantId = Tenant,
                GroupSids = new HashSet<Sid>(),
                TenantRoles = new HashSet<string>([nameof(GatewayRole.CallerAttributeApprover)]),
                ClusterRoles = new HashSet<string>([nameof(GatewayRole.GovernanceAdmin), nameof(GatewayRole.ClusterAdmin)]),
                AuthenticationScheme = "Bearer",
                GroupResolutionStatus = GroupResolutionStatus.Complete
            };
            if (query is not null)
            {
                ctx.Request.QueryString = new QueryString(query);
            }

            ctx.Request.Headers.IfNoneMatch = "*";
            if (body is not null)
            {
                ctx.Request.ContentType = "application/json";
                ctx.Request.Body = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(body));
            }

            ctx.Response.Body = new MemoryStream();
            return ctx;
        }

        var put = Ctx(new { tenant = "tenant-other", application_id = "app-1", attribute = "cost_center", values = new[] { "cc-1" } }, null);
        await (await CallerAttributeAdminEndpoints.PutServiceSetAsync(put, service)).ExecuteAsync(put);
        var delete = Ctx(null, "?tenant=tenant-other");
        await (await CallerAttributeAdminEndpoints.DeleteDefinitionAsync("cost_center", delete, service)).ExecuteAsync(delete);

        repo.TenantsUsed.ShouldNotBeEmpty();
        repo.TenantsUsed.ShouldAllBe(t => t == Tenant);
    }

    private sealed class InMemoryCallerAttributeRepository : ICallerAttributeRepository
    {
        public int ServiceSetSaves { get; private set; }

        public List<TenantId> TenantsUsed { get; } = [];

        public Task<CallerAttributeStoreSnapshot> LoadCallerAttributeSnapshotAsync(CancellationToken ct = default) =>
            Task.FromResult(CallerAttributeStoreSnapshot.Empty);

        public Task<long> GetCallerAttributeGenerationAsync(CancellationToken ct = default) => Task.FromResult(0L);

        public Task<CallerAttributeChangeResult> SaveDefinitionAsync(
            CallerAttributeDefinition definition, string actor, DateTimeOffset at, AuditLogEntry? audit = null, IReadOnlyList<string>? expectedHashes = null, CancellationToken ct = default)
        {
            TenantsUsed.Add(definition.Tenant);
            return Task.FromResult(CallerAttributeChangeResult.Applied);
        }

        public Task<CallerAttributeChangeResult> DeleteDefinitionAsync(
            TenantId tenant, string name, AuditLogEntry? audit = null, CancellationToken ct = default)
        {
            TenantsUsed.Add(tenant);
            return Task.FromResult(CallerAttributeChangeResult.Applied);
        }

        public Task<CallerAttributeChangeResult> SaveServiceSetAsync(
            TenantId tenant, string applicationId, string attributeName, IReadOnlyList<string> values, string actor, DateTimeOffset at, AuditLogEntry? audit = null, IReadOnlyList<string>? expectedHashes = null, CancellationToken ct = default)
        {
            ServiceSetSaves++;
            TenantsUsed.Add(tenant);
            return Task.FromResult(CallerAttributeChangeResult.Applied);
        }
    }

    private sealed class InMemoryCallerAttributeRegistry : ICallerAttributeRegistry
    {
        public ValueTask<CallerAttributeSnapshot> GetAsync(CancellationToken ct) =>
            ValueTask.FromResult(new CallerAttributeSnapshot(
                1,
                [CallerAttributeTestSupport.Definition() with { Status = FilterApprovalStatus.Active }],
                []));

        public void Invalidate() { }
    }
}
