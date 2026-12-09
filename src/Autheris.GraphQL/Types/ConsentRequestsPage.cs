using System.Collections.Generic;
using Autheris.Domain.Model;

namespace Autheris.GraphQL.Types;

/// <summary>One page of consent requests. <see cref="NextCursor"/> is a signed cursor bound to the tenant, the caller and the filter; null on the last page.</summary>
/// <param name="Items">The requests of this page.</param>
/// <param name="NextCursor">Opaque signed cursor for the next page.</param>
public sealed record ConsentRequestsPage(IReadOnlyList<ConsentRequestDto> Items, string? NextCursor);
