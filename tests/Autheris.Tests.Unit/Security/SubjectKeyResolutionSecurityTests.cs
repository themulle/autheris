namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Identity;
using Autheris.Application.Identity.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.GraphQL.Subscriptions;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using Xunit;

/// <summary>
/// The subject lock lookup derives the lock key the same way the key is stored (the realm's canonical user key), whatever claim
/// mapping the authentication handler applied, and deprovisioning revokes tokens only within the initiating tenant unless a
/// canonical ClusterAdmin initiated it. Principals are produced by the JwtBearer token handler with its default inbound claim
/// mapping, the shape the HTTP channel sees for Entra ID and AD FS bearer tokens.
/// </summary>
[Trait("Category", "Security")]
public sealed class SubjectKeyResolutionSecurityTests
{
    private const string EntraRealm = "workforce-entra";
    private const string AdfsRealm = "workforce-adfs";
    private const string ObjectId = "6f1c2a4e-8b3d-4c5e-9f70-1a2b3c4d5e6f";
    private const string AdfsSubject = "adfs-subject-4711";
    private const string WindowsSid = "S-1-5-21-1004336348-1177238915-682003330-512";
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly SymmetricSecurityKey SigningKey = new(Encoding.UTF8.GetBytes("subject-key-resolution-test-signing-key-0123456789"));

    // ---- Lock lookup: HTTP ----

    [Fact]
    public async Task Lockout_denies_entra_bearer_principal_with_mapped_object_identifier()
    {
        var principal = await EntraBearerPrincipalAsync(TenantA, issuedAt: DateTimeOffset.UtcNow);
        principal.FindFirst("oid").ShouldBeNull("the JwtBearer handler maps oid to the object identifier claim type");
        principal.FindFirst("sub").ShouldBeNull("the JwtBearer handler maps sub to the name identifier claim type");
        var store = new LockStore((TenantA, EntraRealm, ObjectId));

        var (context, nextCalled) = await InvokeMiddlewareAsync(principal, store.Repository, Realms());

        nextCalled.ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status401Unauthorized);
    }

    [Fact]
    public async Task Lockout_denies_adfs_bearer_principal_with_windows_sid_and_mapped_subject()
    {
        var principal = await AdfsBearerPrincipalAsync(TenantA);
        principal.FindFirst("sub").ShouldBeNull("the JwtBearer handler maps sub to the name identifier claim type");
        var store = new LockStore((TenantA, AdfsRealm, AdfsSubject));

        var (context, nextCalled) = await InvokeMiddlewareAsync(principal, store.Repository, Realms());

        nextCalled.ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status401Unauthorized);
    }

    [Fact]
    public async Task Lockout_denies_principal_locked_by_its_windows_sid()
    {
        var principal = await AdfsBearerPrincipalAsync(TenantA);
        var store = new LockStore((TenantA, AdfsRealm, WindowsSid));

        var (context, nextCalled) = await InvokeMiddlewareAsync(principal, store.Repository, Realms());

        nextCalled.ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status401Unauthorized);
    }

    [Fact]
    public async Task Lockout_admits_unlocked_entra_bearer_principal_and_queries_the_canonical_key()
    {
        var principal = await EntraBearerPrincipalAsync(TenantA, issuedAt: DateTimeOffset.UtcNow);
        var store = new LockStore((TenantB, EntraRealm, ObjectId), (TenantA, "other-realm", ObjectId));

        var (context, nextCalled) = await InvokeMiddlewareAsync(principal, store.Repository, Realms());

        nextCalled.ShouldBeTrue();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        store.QueriedKeys.ShouldContain((TenantA, EntraRealm, ObjectId));
    }

    [Fact]
    public async Task Lockout_fails_closed_for_mapped_principal_when_the_store_fails()
    {
        var principal = await EntraBearerPrincipalAsync(TenantA, issuedAt: DateTimeOffset.UtcNow);
        var store = new LockStore { Fail = true };

        var (context, nextCalled) = await InvokeMiddlewareAsync(principal, store.Repository, Realms());

        nextCalled.ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
    }

    [Fact]
    public async Task Lock_lookup_derives_the_same_key_for_mapped_and_literal_claims()
    {
        var mapped = await EntraBearerPrincipalAsync(TenantA, issuedAt: DateTimeOffset.UtcNow);
        var literal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("oid", ObjectId), new Claim("sub", "pairwise-sub"), new Claim("autheris:realm", EntraRealm)], "Bearer"));
        var realm = Realms().GetRealm(EntraRealm);

        SubjectLockLookup.CandidateKeys(mapped, realm, EntraRealm)[0].ShouldBe(ObjectId);
        SubjectLockLookup.CandidateKeys(literal, realm, EntraRealm)[0].ShouldBe(ObjectId);
        SubjectLockLookup.CandidateKeys(mapped, realm, EntraRealm).ShouldContain(ObjectId);
        SubjectLockLookup.CandidateKeys(mapped, realm, EntraRealm).ShouldContain($"{EntraRealm}|{ObjectId}");
    }

    // ---- Lock lookup: WebSocket connection_init ----

    [Fact]
    public async Task WebSocket_connection_init_rejects_locked_subject_after_anonymous_upgrade()
    {
        var principal = SocketPrincipal(TenantA);
        var store = new LockStore((TenantA, EntraRealm, ObjectId));

        var result = await ConnectAsync(principal, store.Repository);

        result.Accepted.ShouldBeFalse();
        result.Message.ShouldBe("Subject locked");
    }

    [Fact]
    public async Task WebSocket_connection_init_fails_closed_when_the_lock_store_fails()
    {
        var principal = SocketPrincipal(TenantA);
        var store = new LockStore { Fail = true };

        var result = await ConnectAsync(principal, store.Repository);

        result.Accepted.ShouldBeFalse();
        result.Message.ShouldBe("Subject lock status unavailable");
    }

    [Fact]
    public async Task WebSocket_connection_init_admits_unlocked_subject()
    {
        var principal = SocketPrincipal(TenantA);
        var store = new LockStore((TenantB, EntraRealm, ObjectId));

        var result = await ConnectAsync(principal, store.Repository);

        result.Accepted.ShouldBeTrue();
    }

    // ---- Deprovisioning revocation scope ----

    [Fact]
    public async Task Tenant_deprovisioning_revokes_tokens_of_its_own_tenant_only()
    {
        var revocation = new InMemoryTokenRevocationService();
        var issuedBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var tenantAUser = await EntraBearerPrincipalAsync(TenantA, issuedBefore);
        var tenantBUser = await EntraBearerPrincipalAsync(TenantB, issuedBefore);
        var tenantBUserWithoutIssueTime = BasicPrincipal(TenantB, ObjectId);
        var clusterAdmin = ClusterAdminPrincipal(ObjectId);

        await Service(revocation).DeprovisionAndLockSubjectAsync(TenantA, EntraRealm, ObjectId, "left", "scim-client");

        (await revocation.IsRevokedAsync(tenantAUser)).ShouldBeTrue();
        (await revocation.IsRevokedAsync(tenantBUser)).ShouldBeFalse();
        (await revocation.IsRevokedAsync(tenantBUserWithoutIssueTime)).ShouldBeFalse();
        (await revocation.IsRevokedAsync(clusterAdmin)).ShouldBeFalse();
    }

    [Fact]
    public async Task Tenant_administrator_deprovisioning_never_revokes_another_tenant_or_a_cluster_admin()
    {
        var revocation = new InMemoryTokenRevocationService();
        var clusterAdmin = ClusterAdminPrincipal(WindowsSid);
        var tenantBUser = BasicPrincipal(TenantB, WindowsSid);
        IIdentityDeprovisioningService service = Service(revocation);

        await service.DeprovisionAsync(TenantA, "any-realm", WindowsSid, "admin", new Sid("S-1-5-21-ADMIN"), initiatorIsClusterAdmin: false);

        (await revocation.IsRevokedAsync(clusterAdmin)).ShouldBeFalse();
        (await revocation.IsRevokedAsync(tenantBUser)).ShouldBeFalse();
        (await revocation.IsRevokedAsync(BasicPrincipal(TenantA, WindowsSid))).ShouldBeTrue();
    }

    [Fact]
    public async Task Cluster_admin_deprovisioning_revokes_the_subject_in_every_tenant()
    {
        var revocation = new InMemoryTokenRevocationService();
        var tenantBUser = await EntraBearerPrincipalAsync(TenantB, DateTimeOffset.UtcNow.AddMinutes(-5));
        IIdentityDeprovisioningService service = Service(revocation);

        await service.DeprovisionAsync(TenantA, EntraRealm, ObjectId, "admin", new Sid("S-1-5-21-ROOT"), initiatorIsClusterAdmin: true);

        (await revocation.IsRevokedAsync(tenantBUser)).ShouldBeTrue();
    }

    [Fact]
    public async Task Tenant_scoped_revocation_matches_the_realm_qualified_pipeline_sid()
    {
        var revocation = new InMemoryTokenRevocationService();
        // A principal that only carries the pipeline SID (no raw subject claims) is still covered by the realm-qualified key.
        var sidOnly = new ClaimsPrincipal(new ClaimsIdentity(
            [IdentityClaimIssuers.CreatePrimarySidClaim($"{EntraRealm}|{ObjectId}"), new Claim("tenant_id", TenantA.Value)], "Bearer"));

        await Service(revocation).DeprovisionAndLockSubjectAsync(TenantA, EntraRealm, ObjectId, "left", "scim-client");

        (await revocation.IsRevokedAsync(sidOnly)).ShouldBeTrue();
    }

    [Fact]
    public async Task Token_issued_after_deprovisioning_is_still_denied_by_the_lock()
    {
        var revocation = new InMemoryTokenRevocationService();
        var store = new LockStore();
        await new IdentityDeprovisioningService(store.Repository, NoOpGrantRevocation.Instance, revocation)
            .DeprovisionAndLockSubjectAsync(TenantA, EntraRealm, ObjectId, "left", "admin");
        var reissued = await EntraBearerPrincipalAsync(TenantA, DateTimeOffset.UtcNow.AddMinutes(1));

        (await revocation.IsRevokedAsync(reissued)).ShouldBeFalse("a token issued after the revocation passes the revocation check");
        var (context, nextCalled) = await InvokeMiddlewareAsync(reissued, store.Repository, Realms());

        nextCalled.ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status401Unauthorized);
    }

    // ---- Helpers ----

    private static IdentityDeprovisioningService Service(ITokenRevocationService revocation) =>
        new(new LockStore().Repository, NoOpGrantRevocation.Instance, revocation);

    private static FakeIdentityRealmRegistry Realms() => new(
        [
            new IdentityRealm(EntraRealm, IdentityRealmKind.EntraWorkforce, TenantBindingSpecification.Fixed(TenantA)),
            new IdentityRealm(AdfsRealm, IdentityRealmKind.Adfs, TenantBindingSpecification.Fixed(TenantA), userKeyClaim: "sub")
        ]);

    /// <summary>Validates a signed token with the JwtBearer default token handler (default inbound claim mapping), then adds the claims the identity pipeline stamps.</summary>
    private static async Task<ClaimsPrincipal> ValidateWithJwtBearerAsync(Dictionary<string, object> claims, DateTimeOffset issuedAt, Action<ClaimsIdentity> stampPipelineClaims)
    {
        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://issuer.test/",
            Audience = "api://autheris",
            Claims = claims,
            IssuedAt = issuedAt.UtcDateTime,
            NotBefore = issuedAt.UtcDateTime.AddMinutes(-1),
            Expires = issuedAt.UtcDateTime.AddHours(1),
            SigningCredentials = new SigningCredentials(SigningKey, SecurityAlgorithms.HmacSha256)
        });

        var handler = new JwtBearerOptions().TokenHandlers.Single();
        var result = await handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "https://issuer.test/",
            ValidAudience = "api://autheris",
            IssuerSigningKey = SigningKey,
            ValidateLifetime = false
        });
        result.IsValid.ShouldBeTrue(result.Exception?.Message);
        var identity = result.ClaimsIdentity;
        stampPipelineClaims(identity);
        return new ClaimsPrincipal(identity);
    }

    private static Task<ClaimsPrincipal> EntraBearerPrincipalAsync(TenantId tenant, DateTimeOffset issuedAt) =>
        ValidateWithJwtBearerAsync(
            new Dictionary<string, object> { ["oid"] = ObjectId, ["sub"] = "pairwise-sub-value" },
            issuedAt,
            identity =>
            {
                identity.AddClaim(new Claim("autheris:realm", EntraRealm));
                identity.AddClaim(IdentityClaimIssuers.CreatePrimarySidClaim($"{EntraRealm}|{ObjectId}"));
                identity.AddClaim(new Claim("tenant_id", tenant.Value));
            });

    private static Task<ClaimsPrincipal> AdfsBearerPrincipalAsync(TenantId tenant) =>
        ValidateWithJwtBearerAsync(
            new Dictionary<string, object> { ["sub"] = AdfsSubject, ["upn"] = "alice@corp.test" },
            DateTimeOffset.UtcNow,
            identity =>
            {
                identity.AddClaim(new Claim("autheris:realm", AdfsRealm));
                identity.AddClaim(IdentityClaimIssuers.CreatePrimarySidClaim(WindowsSid));
                identity.AddClaim(new Claim("tenant_id", tenant.Value));
            });

    private static ClaimsPrincipal BasicPrincipal(TenantId tenant, string sid) => new(new ClaimsIdentity(
        [IdentityClaimIssuers.CreatePrimarySidClaim(sid), new Claim("tenant_id", tenant.Value)], "Basic"));

    private static ClaimsPrincipal ClusterAdminPrincipal(string sid) => new(new ClaimsIdentity(
        [IdentityClaimIssuers.CreatePrimarySidClaim(sid), new Claim("oid", sid), new Claim(ClaimTypes.Role, "ClusterAdmin")], "Negotiate"));

    /// <summary>The socket validator does not map inbound claims; the pipeline stamps the realm-qualified SID.</summary>
    private static ClaimsPrincipal SocketPrincipal(TenantId tenant) => new(new ClaimsIdentity(
        [
            new Claim("oid", ObjectId),
            new Claim("autheris:realm", EntraRealm),
            IdentityClaimIssuers.CreatePrimarySidClaim($"{EntraRealm}|{ObjectId}"),
            new Claim("tenant_id", tenant.Value)
        ], "Bearer"));

    private static async Task<(HttpContext Context, bool NextCalled)> InvokeMiddlewareAsync(
        ClaimsPrincipal principal, IIdentityStoreRepository store, IIdentityRealmRegistry realms)
    {
        var nextCalled = false;
        var middleware = new SubjectLockoutMiddleware(_ =>
        {
            nextCalled = true;
            return Task.CompletedTask;
        }, NullLogger<SubjectLockoutMiddleware>.Instance);
        var context = new DefaultHttpContext
        {
            User = principal,
            RequestServices = new ServiceCollection().AddSingleton(realms).BuildServiceProvider()
        };
        context.Response.Body = new System.IO.MemoryStream();

        await middleware.InvokeAsync(context, store);
        return (context, nextCalled);
    }

    private static async Task<(bool Accepted, string? Message)> ConnectAsync(ClaimsPrincipal principal, IIdentityStoreRepository store)
    {
        const string token = "socket-token";
        var validator = NullFake.Create<ISocketTokenValidator>((method, _) =>
            method.Name == nameof(ISocketTokenValidator.ValidateTokenAsync)
                ? Task.FromResult((true, (ClaimsPrincipal?)principal))
                : NullFake.UseDefault);
        var interceptor = new WebSocketAuthInterceptor(
            NullLogger<WebSocketAuthInterceptor>.Instance, validator, realmRegistry: Realms());

        // Anonymous upgrade: the subject lock middleware never saw this principal.
        var httpContext = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddSingleton(store).BuildServiceProvider()
        };
        var connection = NullFake.Create<HotChocolate.AspNetCore.Subscriptions.ISocketConnection>((method, _) =>
            method.Name == "get_HttpContext" ? httpContext : NullFake.UseDefault);
        var session = NullFake.Create<HotChocolate.AspNetCore.Subscriptions.ISocketSession>((method, _) =>
            method.Name == "get_Connection" ? connection : NullFake.UseDefault);
        using var doc = JsonDocument.Parse($"{{\"authorization\":\"Bearer {token}\"}}");
        var payloadElement = doc.RootElement.Clone();
        var payload = NullFake.Create<HotChocolate.AspNetCore.Subscriptions.Protocols.IOperationMessagePayload>((method, _) =>
            method.Name == "get_Payload" ? payloadElement : NullFake.UseDefault);

        var status = await interceptor.OnConnectAsync(session, payload);
        return (status.Accepted, status.Message);
    }

    /// <summary>In-memory subject lock rows behind an <see cref="IIdentityStoreRepository"/> stand-in; every lookup is recorded.</summary>
    private sealed class LockStore
    {
        private readonly HashSet<(TenantId, string, string)> _locks;

        public LockStore(params (TenantId Tenant, string Realm, string Key)[] locks)
        {
            _locks = [.. locks];
            Repository = NullFake.Create<IIdentityStoreRepository>((method, args) => method.Name switch
            {
                nameof(IIdentityStoreRepository.IsSubjectLockedAsync) => IsLocked((TenantId)args![0]!, (string)args[1]!, (string)args[2]!),
                nameof(IIdentityStoreRepository.AddLockAsync) => AddLock((ScimLock)args![0]!),
                _ => NullFake.UseDefault
            });
        }

        public IIdentityStoreRepository Repository { get; }

        public bool Fail { get; init; }

        public List<(TenantId, string, string)> QueriedKeys { get; } = [];

        private Task<bool> IsLocked(TenantId tenantId, string realmId, string userKey)
        {
            if (Fail)
            {
                return Task.FromException<bool>(new TimeoutException("store unavailable"));
            }

            QueriedKeys.Add((tenantId, realmId, userKey));
            return Task.FromResult(_locks.Contains((tenantId, realmId, userKey)));
        }

        private Task AddLock(ScimLock lockEntry)
        {
            _locks.Add((lockEntry.TenantId, lockEntry.RealmId, lockEntry.UserKey));
            return Task.CompletedTask;
        }
    }
}
