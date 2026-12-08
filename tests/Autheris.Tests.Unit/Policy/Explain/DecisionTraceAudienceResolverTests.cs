namespace Autheris.Tests.Unit.Policy.Explain;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Policy.Explain;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DecisionTraceAudienceResolverTests
{
    private sealed class FakeOwnership(bool owner, bool throws = false) : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            throws ? throw new InvalidOperationException("db down") : Task.FromResult(owner);
    }

    private static SecurityPrincipalContext Caller(string? role, bool readOnly)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity("test"));
        if (readOnly)
        {
            principal.AddIdentity(new ClaimsIdentity([new Claim(TokenAccessScope.ClaimType, TokenAccessScope.ReadOnlyValue, null, TokenAccessScope.Issuer)]));
        }

        return TraceFixtures.Caller(tenantRoles: role is null ? [] : [role]) with { Principal = principal };
    }

    public static TheoryData<string, string?, bool, bool, bool, DecisionTraceAudience> Cases => new()
    {
        { "admin", nameof(GatewayRole.GovernanceAdmin), false, false, false, DecisionTraceAudience.Administrator },
        { "auditor", nameof(GatewayRole.SecurityAuditor), false, false, false, DecisionTraceAudience.Administrator },
        { "owner", null, false, true, false, DecisionTraceAudience.Privileged },
        { "delegate", null, false, true, false, DecisionTraceAudience.Privileged },
        { "plain", null, false, false, false, DecisionTraceAudience.Self },
        { "read-only admin", nameof(GatewayRole.GovernanceAdmin), true, false, false, DecisionTraceAudience.Self },
        { "read-only owner", null, true, true, false, DecisionTraceAudience.Self },
        { "restricted admin", nameof(GatewayRole.GovernanceAdmin), false, false, true, DecisionTraceAudience.Self },
        { "restricted owner", null, false, true, true, DecisionTraceAudience.Self },
    };

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task Resolve_IsIdenticalForRestGraphQlMcp_ForSameCaller(
        string label, string? role, bool readOnly, bool owner, bool restricted, DecisionTraceAudience expected)
    {
        // One resolver instance serves every channel; the input is the caller, never the transport.
        var resolver = new DecisionTraceAudienceResolver(new FakeOwnership(owner));
        var caller = Caller(role, readOnly);
        var rest = await resolver.ResolveAsync(caller, TraceFixtures.Orders, restricted, CancellationToken.None);
        var graphQl = await resolver.ResolveAsync(caller, TraceFixtures.Orders, restricted, CancellationToken.None);
        var mcp = await resolver.ResolveAsync(caller, TraceFixtures.Orders, restricted, CancellationToken.None);

        rest.ShouldBe(expected, label);
        graphQl.ShouldBe(rest);
        mcp.ShouldBe(rest);
    }

    [Fact]
    public async Task Resolve_FailsClosedToSelf_WhenOwnershipLookupThrows()
    {
        var resolver = new DecisionTraceAudienceResolver(new FakeOwnership(true, throws: true));
        (await resolver.ResolveAsync(Caller(null, false), TraceFixtures.Orders, false, CancellationToken.None)).ShouldBe(DecisionTraceAudience.Self);
    }

    [Fact]
    public async Task Resolve_PropagatesCancellation()
    {
        var resolver = new DecisionTraceAudienceResolver(new CancelingOwnership());
        await Should.ThrowAsync<OperationCanceledException>(
            async () => await resolver.ResolveAsync(Caller(null, false), TraceFixtures.Orders, false, CancellationToken.None));
    }

    private sealed class CancelingOwnership : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            throw new OperationCanceledException();
    }
}
