namespace Autheris.Application.Identity.Services;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Governance;
using Autheris.Domain.Interfaces;
using Autheris.Application.State;
using Autheris.Domain.Model;
using Autheris.Domain.Options.Security;
using Microsoft.Extensions.Options;

public sealed class MassMembershipChangeQuarantineException : Exception
{
    public double RemovedPercentage { get; }
    public string GroupId { get; }

    public MassMembershipChangeQuarantineException(string groupId, double removedPercentage)
        : base($"Mass membership removal ({removedPercentage:F1}%) on privileged group '{groupId}' exceeds threshold and is quarantined.")
    {
        GroupId = groupId;
        RemovedPercentage = removedPercentage;
    }
}

public sealed class ScimGroupMembershipValidator
{
    private readonly IFunctionalRightRepository? _functionalRightRepository;
    private readonly IAuditWriter _auditWriter;
    private readonly double _thresholdPercentage;
    private readonly IGovernanceDomainRepository? _domainRepository;
    private readonly IEmployeeGroupLookup _employeeGroupLookup;
    private readonly IGovernanceChangeNotifier? _changeNotifier;
    private readonly TimeProvider _timeProvider;
    private readonly IDataProductRepository? _productRepository;
    private readonly IDistributedClusterStateProvider _clusterState;
    private readonly IOptionsMonitor<IdentityRealmsOptions> _options;

    /// <summary>
    /// A change is quarantined only from this many removals within the window (together with the percentage), so an ordinary
    /// removal of one or a few members is never blocked.
    /// </summary>
    public const int MinimumRemovalsForQuarantine = 5;

    private const int DefaultWindowMinutes = 60;

    public ScimGroupMembershipValidator(
        IAuditWriter auditWriter,
        IDistributedClusterStateProvider clusterState,
        IOptionsMonitor<IdentityRealmsOptions> options,
        IFunctionalRightRepository? functionalRightRepository = null,
        double thresholdPercentage = 10.0,
        IGovernanceDomainRepository? domainRepository = null,
        IEmployeeGroupLookup? employeeGroupLookup = null,
        IGovernanceChangeNotifier? changeNotifier = null,
        TimeProvider? timeProvider = null,
        IDataProductRepository? productRepository = null)
    {
        _clusterState = clusterState ?? throw new ArgumentNullException(nameof(clusterState));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _functionalRightRepository = functionalRightRepository;
        _auditWriter = auditWriter ?? throw new ArgumentNullException(nameof(auditWriter));
        _thresholdPercentage = thresholdPercentage;
        _domainRepository = domainRepository;
        _employeeGroupLookup = employeeGroupLookup ?? EmptyEmployeeGroupLookup.Instance;
        _changeNotifier = changeNotifier;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _productRepository = productRepository;
    }

    public Task ValidateMembershipChangeAsync(
        string realmId, string groupId, int currentMemberCount, int membersBeingRemovedCount, CancellationToken ct = default) =>
        ValidateMembershipChangeAsync(realmId, groupId, currentMemberCount, membersBeingRemovedCount, null, null, ct);

    public async Task ValidateMembershipChangeAsync(
        string realmId, string groupId, int currentMemberCount, int membersBeingRemovedCount,
        string? groupObjectSid, string? previousGroupObjectSid = null, CancellationToken ct = default)
    {
        if (currentMemberCount == 0 || membersBeingRemovedCount == 0)
        {
            return;
        }

        var settings = _options.CurrentValue.Scim?.MassChangeProtection;
        if (settings is { Enabled: false })
        {
            return;
        }

        // Removals are counted per group over the mass-change window across requests and replicas, so many single removals add up.
        // An unreachable shared counter falls back to this request alone: removing rights stays possible and is still audited.
        var window = TimeSpan.FromMinutes(settings?.WindowMinutes ?? DefaultWindowMinutes);
        long windowRemovals = membersBeingRemovedCount;
        var counterKey = $"scim:group-removals:{Uri.EscapeDataString(realmId)}:{Uri.EscapeDataString(groupId)}";
        var counted = false;
        var after = await _clusterState.IncrementAsync(counterKey, membersBeingRemovedCount, window, ct).ConfigureAwait(false);
        if (after is { } value)
        {
            windowRemovals = value;
            counted = true;
        }

        var membersAtWindowStart = currentMemberCount + (windowRemovals - membersBeingRemovedCount);
        double percentageRemoved = (double)windowRemovals / membersAtWindowStart * 100.0;
        if (windowRemovals < MinimumRemovalsForQuarantine || percentageRemoved <= _thresholdPercentage)
        {
            return;
        }

        // Check if group is privileged (role-mapped right, owner group, or employee group)
        var groupKeys = PrivilegedGroupLookupHelper.BuildCandidateKeys(realmId, groupId, groupObjectSid, previousGroupObjectSid);

        bool isPrivileged = false;
        if (_functionalRightRepository != null)
        {
            var mappings = await _functionalRightRepository.GetApprovedMappingsForGroupsAndRolesAsync(
                realmId, groupKeys.ToArray(), ct).ConfigureAwait(false);

            foreach (var m in mappings)
            {
                if (m.FunctionalRight.IsPrivileged)
                {
                    isPrivileged = true;
                    break;
                }
            }
        }

        if (!isPrivileged && _domainRepository != null)
        {
            var domainMatches = await PrivilegedGroupLookupHelper.FindMatchingDomainOwnerGroupSidsAsync(
                groupKeys, _domainRepository, stopOnFirst: true, ct).ConfigureAwait(false);
            isPrivileged = domainMatches.Count > 0;
        }

        if (!isPrivileged && _productRepository != null)
        {
            var productMatches = await PrivilegedGroupLookupHelper.FindMatchingProductOwnerGroupSidsAsync(
                groupKeys, _productRepository, stopOnFirst: true, ct).ConfigureAwait(false);
            isPrivileged = productMatches.Count > 0;
        }

        if (!isPrivileged)
        {
            var employeeMatches = await PrivilegedGroupLookupHelper.FindMatchingEmployeeGroupSidsAsync(
                groupKeys, _employeeGroupLookup, configuredEmployeeGroupSids: null, stopOnFirst: true, ct).ConfigureAwait(false);
            isPrivileged = employeeMatches.Count > 0;
        }

        if (isPrivileged)
        {
            if (counted)
            {
                // The blocked change is not applied, so it must not count towards the window.
                await _clusterState.IncrementAsync(counterKey, -membersBeingRemovedCount, window, ct).ConfigureAwait(false);
            }

            // Emit Tier-A audit event
            if (_auditWriter != null)
            {
                var entry = new AuditLogEntry
                {
                    EventType = "SECURITY_MASS_MEMBERSHIP_REVOCATION_BLOCKED",
                    ActorSid = new Sid("SCIM_PUSH"),
                    TargetTable = "IDENTITY_GROUP_MEMBERS",
                    Decision = "DENY",
                    DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                    {
                        realm_id = realmId,
                        group_id = groupId,
                        current_members = currentMemberCount,
                        removed_members = membersBeingRemovedCount,
                        window_removed_members = windowRemovals,
                        minimum_removals = MinimumRemovalsForQuarantine,
                        percentage_removed = percentageRemoved,
                        threshold_percentage = _thresholdPercentage,
                        reason = "mass_membership_change_quarantined"
                    })
                };

                await _auditWriter.RecordRequiredAsync(entry, ct).ConfigureAwait(false);
            }

            if (_changeNotifier != null)
            {
                await _changeNotifier.NotifyAsync(
                    GovernanceChangeEvent.ForIdentity(realmId, _timeProvider.GetUtcNow(), groupId: groupId),
                    ct).ConfigureAwait(false);
            }

            throw new MassMembershipChangeQuarantineException(groupId, percentageRemoved);
        }
    }
}
