namespace Autheris.Application.Governance.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Thread-safe in-memory implementation of <see cref="IClassificationProposalStore"/>.
/// Supports dual-sign-off workflows, reviewer inboxes, and owner assignments.
/// </summary>
public sealed class InMemoryClassificationProposalStore : IClassificationProposalStore
{
    private readonly ConcurrentDictionary<Guid, TableClassificationProposal> _proposals = new();

    public Task SaveProposalAsync(TableClassificationProposal proposal, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(proposal);
        if (_proposals.TryGetValue(proposal.ProposalId, out var existing) &&
            existing.TenantId is { } existingTenant &&
            (proposal.TenantId is not { } nextTenant ||
             !string.Equals(existingTenant.Value, nextTenant.Value, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("Cannot overwrite a classification proposal belonging to a different tenant.");
        }

        _proposals[proposal.ProposalId] = proposal;
        return Task.CompletedTask;
    }

    public Task<TableClassificationProposal?> GetProposalByIdAsync(Guid proposalId, TenantId tenantId, CancellationToken ct = default)
    {
        if (_proposals.TryGetValue(proposalId, out var proposal) && MatchesTenant(proposal, tenantId))
        {
            return Task.FromResult<TableClassificationProposal?>(proposal);
        }

        return Task.FromResult<TableClassificationProposal?>(null);
    }

    public Task<IReadOnlyList<TableClassificationProposal>> GetPendingProposalsAsync(
        TenantId tenantId,
        string? reviewerRole = null,
        Sid? ownerSid = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(tenantId.Value))
        {
            return Task.FromResult<IReadOnlyList<TableClassificationProposal>>(Array.Empty<TableClassificationProposal>());
        }

        IEnumerable<TableClassificationProposal> query = _proposals.Values
            .Where(p => MatchesTenant(p, tenantId));

        // Single approval (Amendment 2): either decider (owner or Data Governance) sees every open proposal; a legacy proposal waiting
        // for the retired second stage is open as well.
        _ = reviewerRole;
        query = query.Where(p => !string.Equals(p.Status, "CLASSIFIED", StringComparison.OrdinalIgnoreCase)
                                 && !string.Equals(p.Status, "REJECTED", StringComparison.OrdinalIgnoreCase));

        if (ownerSid.HasValue && !string.IsNullOrWhiteSpace(ownerSid.Value.Value))
        {
            query = query.Where(p => string.Equals(p.DataOwnerSid, ownerSid.Value.Value, StringComparison.OrdinalIgnoreCase));
        }

        var results = (IReadOnlyList<TableClassificationProposal>)query
            .OrderByDescending(p => p.CreatedAtUtc)
            .ToList();

        return Task.FromResult(results);
    }

    public Task<TableClassificationProposal?> GetProposalByTableAsync(TableIdentifier table, TenantId tenantId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(tenantId.Value))
        {
            return Task.FromResult<TableClassificationProposal?>(null);
        }

        var proposal = _proposals.Values
            .Where(p => MatchesTenant(p, tenantId) && p.TableIdentifier.Equals(table))
            .OrderByDescending(p => p.CreatedAtUtc)
            .FirstOrDefault();

        return Task.FromResult(proposal);
    }

    private static bool MatchesTenant(TableClassificationProposal proposal, TenantId tenantId) =>
        !string.IsNullOrWhiteSpace(tenantId.Value) &&
        proposal.TenantId is { } proposalTenant &&
        !string.IsNullOrWhiteSpace(proposalTenant.Value) &&
        string.Equals(proposalTenant.Value, tenantId.Value, StringComparison.OrdinalIgnoreCase);
}
