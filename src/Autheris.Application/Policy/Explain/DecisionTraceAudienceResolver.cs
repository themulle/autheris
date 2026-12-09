namespace Autheris.Application.Policy.Explain;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Ownership;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>The one place that decides the audience of a decision trace; REST, GraphQL and MCP must all call it.</summary>
public interface IDecisionTraceAudienceResolver
{
    /// <param name="caller">the authenticated caller (not the explained subject).</param>
    /// <param name="table">the explained table.</param>
    /// <param name="restrictedScopeHeld">true when the caller holds a restricted scope.</param>
    ValueTask<DecisionTraceAudience> ResolveAsync(SecurityPrincipalContext caller, TableIdentifier table, bool restrictedScopeHeld, CancellationToken ct);
}

/// <summary>
/// Administrator: governance admin or security auditor. Privileged: owner, delegate or authorized approver of the table in the
/// caller's tenant. Both only with a token that is not read-only and a caller without a restricted scope; everything else
/// (including any failure while checking ownership) is <see cref="DecisionTraceAudience.Self"/>.
/// </summary>
public sealed class DecisionTraceAudienceResolver(IContainerOwnership owners) : IDecisionTraceAudienceResolver
{
    public async ValueTask<DecisionTraceAudience> ResolveAsync(
        SecurityPrincipalContext caller, TableIdentifier table, bool restrictedScopeHeld, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(caller);
        if (restrictedScopeHeld || caller.Principal.IsReadOnly())
        {
            return DecisionTraceAudience.Self;
        }

        if (caller.HasRole(GatewayRole.GovernanceAdmin) || caller.HasRole(GatewayRole.SecurityAuditor))
        {
            return DecisionTraceAudience.Administrator;
        }

        try
        {
            return await owners.IsAuthorizedApproverForTableInTenantAsync(table, caller.UserSid, caller.TenantId, ct).ConfigureAwait(false)
                ? DecisionTraceAudience.Privileged
                : DecisionTraceAudience.Self;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            return DecisionTraceAudience.Self;
        }
    }
}
