namespace Autheris.Application.Security;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>#1936: decides whether a caller owns the datasource domain of a secret reference.</summary>
public interface IDatasourceSecretOwnerCheck
{
    /// <summary>
    /// True when <paramref name="caller"/> is a member of the owner group of the one governance domain named <paramref name="domain"/>
    /// (case-insensitive). Anything else is false: no or several such domains, no owner group, degraded group resolution.
    /// </summary>
    ValueTask<bool> IsDomainOwnerAsync(SecurityPrincipalContext caller, string domain, CancellationToken ct);
}

/// <inheritdoc />
public sealed class DatasourceSecretOwnerCheck(
    IGovernanceDomainRepository domains,
    IGovernanceCapabilities capabilities) : IDatasourceSecretOwnerCheck
{
    private readonly IGovernanceDomainRepository _domains = domains ?? throw new ArgumentNullException(nameof(domains));
    private readonly IGovernanceCapabilities _capabilities = capabilities ?? throw new ArgumentNullException(nameof(capabilities));

    private const int MaxPages = 20;

    public async ValueTask<bool> IsDomainOwnerAsync(SecurityPrincipalContext caller, string domain, CancellationToken ct)
    {
        if (caller is null || !caller.IsAuthenticated ||
            caller.GroupResolutionStatus == GroupResolutionStatus.Degraded || string.IsNullOrWhiteSpace(domain))
        {
            return false;
        }

        GovernanceDomain? match = null;
        var pageSize = IGovernanceDomainRepository.MaxPageSize;
        for (var page = 0; page < MaxPages; page++)
        {
            var batch = await _domains.ListAsync(pageSize, page * pageSize, ct).ConfigureAwait(false);
            foreach (var candidate in batch)
            {
                if (!string.Equals(candidate.Name, domain, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (match is not null)
                {
                    return false; // ambiguous name: no owner can be established (fail closed)
                }

                match = candidate;
            }

            if (batch.Count < pageSize)
            {
                break;
            }

            if (page == MaxPages - 1)
            {
                return false; // the listing was cut: a second domain of that name cannot be ruled out
            }
        }

        return match is { IsSystemUnassigned: false, OwnerGroupSid: not null } &&
               await _capabilities.IsOwnerMemberAsync(caller, new ContainerRef(ContainerKind.Domain, match.Id), ct).ConfigureAwait(false);
    }
}
