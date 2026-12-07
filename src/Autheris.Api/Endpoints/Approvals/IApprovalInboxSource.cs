namespace Autheris.Api.Endpoints.Approvals;

using Microsoft.AspNetCore.Http;

/// <summary>One kind of reviewable item the inbox merges.</summary>
internal interface IApprovalInboxSource
{
    ApprovalKind Kind { get; }

    /// <summary>
    /// Lists the pending items the caller may decide, newest first, at most <paramref name="cap"/>. Authorization is the one of the decision
    /// route of this kind. A failure propagates: the inbox never serves a silently partial result.
    /// </summary>
    Task<InboxSourceResult> ListAsync(HttpContext context, int cap, CancellationToken ct);
}

/// <summary>Authorized items of one source, ordered newest first, plus whether more authorized items may exist beyond the cap.</summary>
internal sealed record InboxSourceResult(IReadOnlyList<InboxItemDto> Items, bool Truncated)
{
    public static InboxSourceResult Empty { get; } = new([], false);
}
