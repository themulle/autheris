namespace Autheris.Tests.Unit.Security.SingleDomain;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Identity;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>
/// Without tenants, two realms can issue the same <c>sub</c>. The identity pipeline binds the user SID to the realm
/// (<c>&lt;realm&gt;|&lt;user key&gt;</c>), and every owner key (async jobs, MCP sessions, HitL step-up tickets, idempotency records) is
/// derived from that SID, so the two callers never share ownership.
/// </summary>
[Trait("Category", "Security")]
public sealed class RealmOwnershipSeparationSecurityTests
{
    private const string SharedSub = "user-42";
    private const string IssuerA = "https://idp-a.example.com/";
    private const string IssuerB = "https://idp-b.example.com/";

    [Fact]
    [Trait("Category", "Security")]
    public async Task SameSubDifferentRealm_NeverShareOwnership()
    {
        var pipeline = CreatePipeline();
        var callerA = await pipeline.ProcessAsync(Raw(IssuerA), "Bearer", clientCert: null, CancellationToken.None);
        var callerB = await pipeline.ProcessAsync(Raw(IssuerB), "Bearer", clientCert: null, CancellationToken.None);
        (callerA.Identity?.IsAuthenticated ?? false).ShouldBeTrue("the realm A token is accepted");
        (callerB.Identity?.IsAuthenticated ?? false).ShouldBeTrue("the realm B token is accepted");

        // The user SID is realm-bound.
        var sidA = callerA.GetUserSid()?.Value;
        var sidB = callerB.GetUserSid()?.Value;
        sidA.ShouldBe("oidc-a|" + SharedSub);
        sidB.ShouldBe("oidc-b|" + SharedSub);
        callerA.GetAllUserSids().Select(s => s.Value).ShouldNotContain(SharedSub);
        callerA.GetAllUserSids().Intersect(callerB.GetAllUserSids()).ShouldBeEmpty();

        // Async query jobs.
        var jobOwnerA = AsyncJobOwner.Resolve(callerA);
        var jobOwnerB = AsyncJobOwner.Resolve(callerB);
        jobOwnerA.ShouldNotBeNull();
        jobOwnerB.ShouldNotBeNull();
        jobOwnerA.ShouldNotBe(jobOwnerB);

        // Idempotency records: the caller scope is the security context user SID.
        var contextA = SecurityPrincipalContext.FromPrincipal(callerA);
        var contextB = SecurityPrincipalContext.FromPrincipal(callerB);
        contextA.UserSid.ShouldNotBe(contextB.UserSid);
        IdempotencyKeyEndpointFilter.BuildStoreKey("POST", "/api/v1/products", "sid:" + contextA.UserSid.Value, "key-1")
            .ShouldNotBe(IdempotencyKeyEndpointFilter.BuildStoreKey("POST", "/api/v1/products", "sid:" + contextB.UserSid.Value, "key-1"));

        // MCP sessions carry the caller SID as their owner; HitL step-up tickets bind the requester SID of the session or principal.
        var sessions = new McpSessionStore(NullLogger<McpSessionStore>.Instance);
        var sessionA = sessions.CreateSession("mcp-client", sidA);
        var sessionB = sessions.CreateSession("mcp-client", sidB);
        sessionA.UserSid.ShouldBe(sidA);
        sessionB.UserSid.ShouldBe(sidB);
        string.Equals(sessionA.UserSid, sessionB.UserSid, StringComparison.Ordinal).ShouldBeFalse();
        string.Equals(sessionA.UserSid, sessionB.UserSid, StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SameSubDifferentRealm_InboundPrimarySidClaim_CannotMergeOwners()
    {
        // A token of realm B that asserts the realm-A SID as an inbound PrimarySid is still bound to realm B.
        var pipeline = CreatePipeline();
        var forged = Raw(IssuerB, new Claim(ClaimTypes.PrimarySid, "oidc-a|" + SharedSub), new Claim("objectSid", "oidc-a|" + SharedSub));

        var caller = await pipeline.ProcessAsync(forged, "Bearer", clientCert: null, CancellationToken.None);

        caller.GetUserSid()?.Value.ShouldBe("oidc-b|" + SharedSub);
        AsyncJobOwner.Resolve(caller).ShouldBe("oidc-b|" + SharedSub);
    }

    private static IdentityPipeline CreatePipeline()
    {
        var registry = new IdentityRealmRegistry();
        registry.RegisterRealm(Realm("oidc-a", IssuerA));
        registry.RegisterRealm(Realm("oidc-b", IssuerB));
        return new IdentityPipeline(registry, new EmptyGroupResolver(), NSubstitute.Substitute.For<Autheris.Application.Audit.IAuditWriter>());
    }

    private static IdentityRealm Realm(string id, string issuer) => new(
        id,
        IdentityRealmKind.GenericOidc,
        groupSource: RealmGroupSource.None,
        issuers: [issuer],
        userKeyClaim: "sub");

    private static ClaimsPrincipal Raw(string issuer, params Claim[] extra)
    {
        var claims = new List<Claim>
        {
            new("iss", issuer),
            new("sub", SharedSub),
            new("scp", "data.read"),
        };
        claims.AddRange(extra);
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
    }

    private sealed class EmptyGroupResolver : IGroupSidResolver
    {
        public ValueTask<GroupResolution> ResolveAsync(ClaimsPrincipal normalized, IdentityRealm realm, string scheme, CancellationToken ct) =>
            ValueTask.FromResult(new GroupResolution(new HashSet<Sid>(), GroupResolutionStatus.Complete, "test", DateTimeOffset.UtcNow.AddMinutes(5)));
    }
}
