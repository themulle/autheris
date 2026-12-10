namespace Autheris.Application.VirtualFilters;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Query of the effective-filters inspection for the request tenant: raw <c>user</c>, <c>groups</c>, <c>roles</c> and <c>table</c> values (validated by
/// the inspector) and, for the list mode, the last table of the previous page (<paramref name="After"/>, from the verified cursor) and the page size.
/// </summary>
public sealed record EffectiveFilterQuery(string? User, string? Groups, string? Roles, string? Table, string? After = null, int Limit = 50);

public enum EffectiveFilterInspectionKind
{
    Forbidden,
    BadRequest,
    NotFound,
    SingleTable,
    Page
}

/// <summary>One line of the paged list mode.</summary>
public sealed record EffectiveFilterListItem(string Table, string Decision, IReadOnlyList<string> AppliedFilters, string? Reason);

public sealed record EffectiveFilterInspection
{
    public required EffectiveFilterInspectionKind Kind { get; init; }
    public string? Error { get; init; }
    public string? User { get; init; }
    public TableMetadata? Table { get; init; }
    public MandatoryFilterExplanation? Explanation { get; init; }
    public IReadOnlyList<EffectiveFilterListItem> Items { get; init; } = [];

    /// <summary>The last table of this page when another page follows, else null.</summary>
    public string? NextPosition { get; init; }
}

/// <summary>authorization, audit and resolution of the effective-filters inspection (phase 6 of the virtual filters).</summary>
public interface IEffectiveFilterInspector
{
    Task<EffectiveFilterInspection> InspectAsync(SecurityPrincipalContext caller, EffectiveFilterQuery query, CancellationToken ct);
}
