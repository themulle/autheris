namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;

/// <summary>Non-blocking approval-time structural effect summary (identifiers, flags, and counts only).</summary>
public sealed record ApprovalEffectPreviewDto(
    int MatchedObjectCount,
    bool IncludesFutureObjects,
    bool RedundantGrant,
    bool EmptyHardIntersection,
    IReadOnlyList<Guid> RedundantGrantIds,
    IReadOnlyList<string> Flags);

/// <summary>
/// Issue #34: Self-service consent request DTO for own requests and approver inboxes.
/// </summary>
public sealed class ConsentRequestDto
{
    public Guid Id { get; init; }
    public Guid TableId { get; init; }
    public string TableIdentifier { get; init; } = string.Empty;
    public string RequesterSid { get; init; } = string.Empty;
    public string RequestedGranteeType { get; init; } = string.Empty;
    public string? RequestedGranteeRef { get; init; }
    public string? BusinessJustification { get; init; }
    public string Status { get; init; } = string.Empty;
    public DateTimeOffset RequestedAt { get; init; }
    public DateTimeOffset? RequestedValidTo { get; init; }
    public string? ContextJson { get; init; }
    public ApprovalEffectPreviewDto? EffectPreview { get; init; }
}

/// <summary>
/// Issue #34: Active consent summary DTO.
/// </summary>
public sealed class ConsentDto
{
    public Guid Id { get; init; }
    public string TableIdentifier { get; init; } = string.Empty;
    public string Effect { get; init; } = string.Empty;
    public string GranteeType { get; init; } = string.Empty;
    public string? GranteeSid { get; init; }
    public DateTimeOffset ValidFrom { get; init; }
    public DateTimeOffset ValidTo { get; init; }
    public IReadOnlyList<string> Columns { get; init; } = [];

    /// <summary>owner-authored description (output only through<c>ConsentDescriptionText.ForOutput</c>); <c>null</c> when none or not trusted.</summary>
    public string? Description { get; init; }

    /// <summary>The grant kind in the wire spelling of the REST grant list (<c>DATA</c> or <c>UNMASK</c>).</summary>
    public string GrantKind { get; init; } = "DATA";

    /// <summary>The end of the grant after the individual-grant limit was applied.</summary>
    public DateTimeOffset EffectiveValidTo { get; init; }

    public bool IsActive { get; init; }

    /// <summary>The columns an unmask grant targets; <c>null</c> for a data grant.</summary>
    public IReadOnlyList<string>? TargetColumns { get; init; }
}
