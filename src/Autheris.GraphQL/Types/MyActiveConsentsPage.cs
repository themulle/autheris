using System.Collections.Generic;
using Autheris.Domain.Model;

namespace Autheris.GraphQL.Types;

/// <summary>One page of the active grants of the caller. <see cref="NextCursor"/> is a signed cursor, null on the last page.</summary>
/// <param name="Items">The grants of this page.</param>
/// <param name="NextCursor">Opaque signed cursor for the next page, bound to the tenant, the caller and the filter.</param>
/// <param name="GroupsTruncated">Group SIDs were dropped from the subject set because it reached its cap.</param>
public sealed record MyActiveConsentsPage(IReadOnlyList<ConsentDto> Items, string? NextCursor, bool GroupsTruncated);
