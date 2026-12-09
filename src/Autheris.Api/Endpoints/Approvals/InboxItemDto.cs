namespace Autheris.Api.Endpoints.Approvals;

using System.Text.Json.Serialization;
using Autheris.Application.Common.Paging;

/// <summary>Where to read and where to decide one inbox item.</summary>
/// <param name="Self">Read route of the item, when it has one.</param>
/// <param name="Decision">The decision sub-resource of the item.</param>
public sealed record InboxLinks(
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Self,
    string Decision);

/// <summary>
/// One reviewable item. Carries identity, age, a short human label and links only: never manifest, diff, column or masking content.
/// </summary>
public sealed record InboxItemDto(
    string Kind,
    string Id,
    DateTimeOffset CreatedAt,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Target,
    InboxLinks Links);

/// <summary>One page of the approver inbox; <c>truncatedKinds</c> is only present when a source reached its cap.</summary>
public sealed record InboxPage(
    IReadOnlyList<InboxItemDto> Items,
    string? NextCursor,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? TruncatedKinds = null)
    : Page<InboxItemDto>(Items, NextCursor);
