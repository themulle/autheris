namespace Autheris.Application.Common.Paging;

using System.Collections.Generic;
using System.Text.Json.Serialization;

/// <summary>
/// Common envelope of a paged list. <c>nextCursor</c> is always serialized: <see langword="null"/> marks the last page,
/// and an empty <see cref="Items"/> list with a <see langword="null"/> cursor is the empty result.
/// </summary>
/// <param name="Items">The items of this page.</param>
/// <param name="NextCursor">Opaque token of the next page, or <see langword="null"/> at the end.</param>
/// <param name="TotalCount">Count of the items the caller may see after filtering, only where it can be computed that way.</param>
public record Page<T>(
    IReadOnlyList<T> Items,
    string? NextCursor,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? TotalCount = null)
{
    /// <summary>The empty page: no items and no continuation.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1000:Do not declare static members on generic types", Justification = "Shared empty-page value of the paging envelope.")]
    public static Page<T> Empty { get; } = new([], null);
}
