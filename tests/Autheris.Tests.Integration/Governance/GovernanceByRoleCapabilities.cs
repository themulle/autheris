namespace Autheris.Tests.Integration.Governance;

using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>Capability source of the handler-level catalog tests: the GovernanceAdmin role carries governance capacity.</summary>
internal sealed class GovernanceByRoleCapabilities : IGovernanceCapabilities
{
    public bool IsGovernance(ClaimsPrincipal? principal, TenantId tenant) => principal?.IsInRole("GovernanceAdmin") == true;

    public bool IsItAdmin(ClaimsPrincipal? principal, TenantId tenant) => false;

    public ValueTask<bool> IsOwnerMemberAsync(SecurityPrincipalContext principal, ContainerRef container, CancellationToken ct) => ValueTask.FromResult(false);

    public ValueTask<bool> CanClassifyAsync(SecurityPrincipalContext principal, ContainerRef container, TenantId objectTenant, CancellationToken ct) => ValueTask.FromResult(false);

    public bool CanEditPolicy(ClaimsPrincipal? principal, TenantId objectTenant) => IsGovernance(principal, objectTenant);
}

/// <summary>Container ownership of the handler-level catalog tests: nobody owns anything, so only administrators manage a dataset.</summary>
internal sealed class NoOwnership : Autheris.Application.Governance.Ownership.IContainerOwnership
{
    public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(Autheris.Domain.Common.TableIdentifier table, CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

    public Task<bool> IsAuthorizedApproverForTableAsync(Autheris.Domain.Common.TableIdentifier table, Autheris.Domain.Common.Sid approverSid, CancellationToken ct = default)
        => Task.FromResult(false);
}
