namespace Autheris.Api.Endpoints.Approvals;

using System.Globalization;
using System.Runtime.CompilerServices;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Declarative;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

/// <summary>Bounds and shared helpers of the inbox sources.</summary>
internal static class InboxSourceLimits
{
    /// <summary>Authorized items one source contributes.</summary>
    public const int PerSourceCap = 500;

    /// <summary>Candidates one source examines before authorization.</summary>
    public const int ScanCap = 2000;

    /// <summary>
    /// Examines <paramref name="candidates"/> (already newest first) in order, keeps the authorized ones and stops at the item after
    /// <paramref name="cap"/> or at <see cref="ScanCap"/>. A kind is only reported as truncated when the caller was authorized for at least one item,
    /// so a hidden item never raises a signal.
    /// </summary>
    public static Task<InboxSourceResult> CollectAsync<T>(
        IReadOnlyList<T> candidates,
        int cap,
        Func<T, CancellationToken, Task<InboxItemDto?>> authorize,
        CancellationToken ct) =>
        CollectAsync(Enumerate(candidates), cap, authorize, ct);

    /// <summary>
    /// The streaming form of <see cref="CollectAsync{T}(IReadOnlyList{T}, int, Func{T, CancellationToken, Task{InboxItemDto?}}, CancellationToken)"/>: the same rules, but the
    /// candidates are produced lazily, so no page is fetched beyond the item after <paramref name="cap"/> or <see cref="ScanCap"/>.
    /// </summary>
    public static async Task<InboxSourceResult> CollectAsync<T>(
        IAsyncEnumerable<T> candidates,
        int cap,
        Func<T, CancellationToken, Task<InboxItemDto?>> authorize,
        CancellationToken ct)
    {
        var items = new List<InboxItemDto>();
        var examined = 0;
        await foreach (var candidate in candidates.WithCancellation(ct).ConfigureAwait(false))
        {
            if (examined >= ScanCap)
            {
                return new InboxSourceResult(items, items.Count > 0);
            }

            examined++;
            if (await authorize(candidate, ct).ConfigureAwait(false) is not { } item)
            {
                continue;
            }

            if (items.Count >= cap)
            {
                return new InboxSourceResult(items, true);
            }

            items.Add(item);
        }

        return new InboxSourceResult(items, false);
    }

    private static async IAsyncEnumerable<T> Enumerate<T>(IReadOnlyList<T> candidates)
    {
        foreach (var candidate in candidates)
        {
            yield return candidate;
        }

        await Task.CompletedTask.ConfigureAwait(false);
    }

    public static InboxItemDto Item(ApprovalKind kind, string id, DateTimeOffset createdAt, string? target, string? self, string decision) =>
        new(ApprovalKinds.ToWire(kind), id, createdAt.ToUniversalTime(), target, new InboxLinks(self, decision));

    public static string Id(Guid id) => id.ToString("D", CultureInfo.InvariantCulture);
}

/// <summary>Pending HitL step-up tickets of the caller's own tenant that the caller may decide (the gate of the ticket decision route).</summary>
internal sealed class HitLInboxSource : IApprovalInboxSource
{
    public ApprovalKind Kind => ApprovalKind.HitlTicket;

    public async Task<InboxSourceResult> ListAsync(HttpContext context, int cap, CancellationToken ct)
    {
        var services = context.RequestServices;
        if (!services.GetRequiredService<IOptions<GatewayOptions>>().Value.HitLStepUp.Enabled || !EndpointSecurity.IsRequestApprover(context))
        {
            return InboxSourceResult.Empty;
        }

        var approver = HitLEndpoints.BuildApproverContext(context);
        if (approver == null || string.IsNullOrWhiteSpace(approver.TenantId))
        {
            // Never ask the service for "all tenants": without an own tenant the source is empty.
            return InboxSourceResult.Empty;
        }

        var tickets = services.GetRequiredService<IHitLStepUpApprovalService>()
            .GetPendingTickets(approver.TenantId)
            .OrderByDescending(static t => t.CreatedAt)
            .ThenBy(static t => t.ApprovalId, StringComparer.Ordinal)
            .ToList();

        // The ownership answer depends on the target table only (tenant and approver are fixed), so it is asked once per table.
        var perTable = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        return await InboxSourceLimits.CollectAsync(tickets, cap, async (ticket, token) =>
        {
            var key = ticket.TargetTable.ToString();
            if (!perTable.TryGetValue(key, out var allowed))
            {
                allowed = await HitLEndpoints.MayDecideTicketAsync(context, ticket, approver, token).ConfigureAwait(false);
                perTable[key] = allowed;
            }

            return allowed
                ? InboxSourceLimits.Item(
                    ApprovalKind.HitlTicket,
                    ticket.ApprovalId,
                    ticket.CreatedAt,
                    key,
                    null,
                    $"{ApiRoutes.Governance}/hitl/tickets/{Uri.EscapeDataString(ticket.ApprovalId)}/decision")
                : null;
        }, ct).ConfigureAwait(false);
    }
}

/// <summary>Pending classification proposals of the caller's tenant for which the caller resolves as reviewer (the gate of the decision route).</summary>
internal sealed class ClassificationInboxSource : IApprovalInboxSource
{
    public ApprovalKind Kind => ApprovalKind.ClassificationProposal;

    public async Task<InboxSourceResult> ListAsync(HttpContext context, int cap, CancellationToken ct)
    {
        var services = context.RequestServices;
        var tenant = EndpointSecurity.GetRequestTenant(context);
        var store = services.GetRequiredService<IClassificationProposalStore>();
        var capabilities = services.GetService<IGovernanceCapabilities>();
        var domains = services.GetService<IGovernanceDomainRepository>();
        var tables = services.GetService<ITableMetadataRepository>();

        var isGovernance = GatewayPolicies.HasRequestRole(context, GatewayRole.GovernanceAdmin) || EndpointSecurity.IsGlobalGovernanceAdmin(context.User);
        var callerSid = context.User.GetUserSid()?.Value;
        var proposals = (await store.GetPendingProposalsAsync(tenant, null, null, ct).ConfigureAwait(false))
            // Outside Data Governance a caller can only decide proposals of which they are the data owner, so other rows never reach the DB-backed resolution.
            .Where(p => isGovernance || (!string.IsNullOrWhiteSpace(callerSid) && string.Equals(p.DataOwnerSid, callerSid, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(static p => p.CreatedAtUtc)
            .ThenBy(static p => p.ProposalId.ToString("D", CultureInfo.InvariantCulture), StringComparer.Ordinal)
            .ToList();

        // The reviewer answer depends on the table and the proposal owner only, so it is resolved once per pair.
        var perPair = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        return await InboxSourceLimits.CollectAsync(proposals, cap, async (proposal, token) =>
        {
            var key = $"{proposal.TableIdentifier}|{proposal.DataOwnerSid}";
            if (!perPair.TryGetValue(key, out var allowed))
            {
                var identity = await GovernanceClassificationEndpoints
                    .ResolveReviewerAsync(context, proposal, capabilities, domains, tables, token).ConfigureAwait(false);
                allowed = identity.Error == null;
                perPair[key] = allowed;
            }

            if (!allowed)
            {
                return null;
            }

            var id = InboxSourceLimits.Id(proposal.ProposalId);
            return InboxSourceLimits.Item(
                ApprovalKind.ClassificationProposal,
                id,
                proposal.CreatedAtUtc,
                proposal.TableIdentifier.ToString(),
                $"{ApiRoutes.Governance}/classification/proposals/{id}",
                $"{ApiRoutes.Governance}/classification/proposals/{id}/decision");
        }, ct).ConfigureAwait(false);
    }
}

/// <summary>Pending manifest proposals the caller may confirm (Data Governance in the own tenant, never the caller's own submissions).</summary>
internal sealed class ManifestInboxSource : IApprovalInboxSource
{
    public ApprovalKind Kind => ApprovalKind.ManifestProposal;

    public async Task<InboxSourceResult> ListAsync(HttpContext context, int cap, CancellationToken ct)
    {
        var service = context.RequestServices.GetRequiredService<ManifestProposalService>();
        var callerContext = context.GetSecurityContext() ?? SecurityPrincipalContext.FromPrincipal(context.User);
        var pending = await service.ListDecidableAsync(context.User, cap, callerContext, ct).ConfigureAwait(false);
        var items = pending.Items
            .OrderByDescending(static p => p.SubmittedAt)
            .ThenBy(static p => InboxSourceLimits.Id(p.Id), StringComparer.Ordinal)
            .Take(cap)
            .Select(static p =>
            {
                var id = InboxSourceLimits.Id(p.Id);
                return InboxSourceLimits.Item(
                    ApprovalKind.ManifestProposal,
                    id,
                    p.SubmittedAt,
                    p.ScopeName,
                    $"{ApiRoutes.ConsentManifests}/proposals/{id}",
                    $"{ApiRoutes.ConsentManifests}/proposals/{id}/decision");
            })
            .ToList();

        return new InboxSourceResult(items, items.Count > 0 && pending.HasMore);
    }
}

/// <summary>Pending dbt metadata proposals; only the canonical ClusterAdmin sees them (the gate of the dbt decision route). Skipped without a repository.</summary>
internal sealed class DbtInboxSource : IApprovalInboxSource
{
    public ApprovalKind Kind => ApprovalKind.DbtProposal;

    public async Task<InboxSourceResult> ListAsync(HttpContext context, int cap, CancellationToken ct)
    {
        if (!EndpointSecurity.IsGlobalGovernanceAdmin(context.User) ||
            context.RequestServices.GetService<IDbtProposalRepository>() is not { } repository)
        {
            return InboxSourceResult.Empty;
        }

        var proposals = (await repository.GetPendingProposalsAsync(null, ct).ConfigureAwait(false))
            .Where(static p => p.Status == DbtProposalStatus.PendingReview)
            .OrderByDescending(static p => p.CreatedAt)
            .ThenBy(static p => InboxSourceLimits.Id(p.Id), StringComparer.Ordinal)
            .ToList();

        return await InboxSourceLimits.CollectAsync(proposals, cap, (proposal, _) =>
        {
            var id = InboxSourceLimits.Id(proposal.Id);
            return Task.FromResult<InboxItemDto?>(InboxSourceLimits.Item(
                ApprovalKind.DbtProposal,
                id,
                proposal.CreatedAt,
                proposal.Table.ToString(),
                null,
                $"{ApiRoutes.DbtIntegration}/proposals/{id}/decision"));
        }, ct).ConfigureAwait(false);
    }
}

/// <summary>Pending consent requests the caller is eligible to decide, through the existing inbox service (its caller scoping is the authorization).</summary>
internal sealed class ConsentInboxSource : IApprovalInboxSource
{
    private const int MaxServiceCalls = 10;

    public ApprovalKind Kind => ApprovalKind.ConsentRequest;

    public async Task<InboxSourceResult> ListAsync(HttpContext context, int cap, CancellationToken ct)
    {
        var (tenantId, userSid, _, isServicePrincipal, _, _) = ConsentApiEndpoints.ResolveCaller(context);
        if (isServicePrincipal || !userSid.HasValue)
        {
            // Decisions are made by people; an application identity has no inbox.
            return InboxSourceResult.Empty;
        }

        var inbox = context.RequestServices.GetRequiredService<PermissionInboxService>();
        var caller = context.GetSecurityContext() ?? SecurityPrincipalContext.FromPrincipal(context.User);
        var items = new List<InboxItemDto>();
        string? cursor = null;
        var more = false;
        for (var call = 0; call < MaxServiceCalls; call++)
        {
            var page = await inbox.GetInboxAsync(caller, tenantId, cursor, cap + 1 - items.Count, ct).ConfigureAwait(false);
            foreach (var entry in page.Items)
            {
                if (items.Count >= cap)
                {
                    return new InboxSourceResult(items, true);
                }

                var request = entry.Request;
                var id = InboxSourceLimits.Id(request.Id);
                items.Add(InboxSourceLimits.Item(
                    ApprovalKind.ConsentRequest,
                    id,
                    request.RequestedAt,
                    request.TableId != Guid.Empty ? request.TableIdentifier.ToString() : null,
                    $"{ApiRoutes.Consents}/requests/{id}",
                    $"{ApiRoutes.Consents}/requests/{id}/decision"));
            }

            cursor = page.NextCursor;
            more = cursor is not null;
            if (!more || page.Items.Count == 0)
            {
                break;
            }
        }

        // Ran out of service calls with a continuation left: more may exist, but only report it when the caller sees something.
        return new InboxSourceResult(items, more && items.Count > 0);
    }
}

/// <summary>
/// Pending access-profile assignments the caller may approve: the items the decision route would accept (its GovernanceAdmin policy, then the shared
/// decider gate with approve semantics), so the caller's own requests and assignments granted to the caller never appear. An application identity has no inbox.
/// </summary>
internal sealed class ProfileAssignmentInboxSource : IApprovalInboxSource
{
    public ApprovalKind Kind => ApprovalKind.ProfileAssignment;

    public async Task<InboxSourceResult> ListAsync(HttpContext context, int cap, CancellationToken ct)
    {
        var (_, userSid, _, isServicePrincipal, _, _) = ConsentApiEndpoints.ResolveCaller(context);
        var tenantId = EndpointSecurity.GetRequestTenant(context);
        var callerSid = context.User.GetUserSid()?.Value ?? userSid?.Value;
        // Only a caller who passes the decision route's GovernanceAdmin policy may decide; anyone else learns no profile or assignment id
        // and causes no store or catalog read.
        if (isServicePrincipal || string.IsNullOrWhiteSpace(callerSid) || !GatewayPolicies.SatisfiesGovernanceAdminPolicy(context))
        {
            return InboxSourceResult.Empty;
        }

        var repository = context.RequestServices.GetRequiredService<IAccessProfileRepository>();
        var ownerCache = new Dictionary<string, IResult?>(StringComparer.Ordinal);
        return await InboxSourceLimits.CollectAsync(
            PendingAsync(repository, tenantId, ct),
            cap,
            async (entry, token) =>
            {
                if (await GovernanceEndpoints.CheckProfileAssignmentDeciderAsync(context, entry.Profile, entry.Assignment, callerSid, approve: true, token, ownerCache).ConfigureAwait(false) is not null)
                {
                    return null;
                }

                var profileId = Uri.EscapeDataString(entry.Profile.ProfileId);
                var id = InboxSourceLimits.Id(entry.Assignment.Id);
                return InboxSourceLimits.Item(
                    ApprovalKind.ProfileAssignment,
                    id,
                    entry.Assignment.AssignedAt,
                    entry.Profile.ProfileId,
                    $"/api/v1/governance/access-profiles/{profileId}",
                    $"/api/v1/governance/access-profiles/{profileId}/assignments/{id}/decision");
            },
            ct).ConfigureAwait(false);
    }

    /// <summary>
    /// The pending assignments of the tenant, newest first, one store page at a time. The keyset cursor is built from the last row the store returned in this
    /// request and never leaves the process; the consumer stops reading at its own bounds, so later pages are only fetched on demand.
    /// </summary>
    private static async IAsyncEnumerable<PendingAccessProfileAssignment> PendingAsync(
        IAccessProfileRepository repository, TenantId tenantId, [EnumeratorCancellation] CancellationToken ct)
    {
        PendingAssignmentKey? after = null;
        while (true)
        {
            var page = await repository.ListPendingAssignmentsAsync(tenantId, InboxSourceLimits.PerSourceCap, after, ct).ConfigureAwait(false);
            foreach (var entry in page.Items)
            {
                yield return entry;
            }

            if (!page.HasMore || page.Items.Count == 0)
            {
                yield break;
            }

            var last = page.Items[^1].Assignment;
            after = new PendingAssignmentKey(last.AssignedAt, last.Id);
        }
    }
}
