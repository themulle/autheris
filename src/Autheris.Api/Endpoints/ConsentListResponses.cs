namespace Autheris.Api.Endpoints;

using System.Collections.Generic;
using Autheris.Application.Common.Paging;

/// <summary>A page of the caller's grants; <see cref="GroupsTruncated"/> reports that the group filter was cut at the grantee limit.</summary>
public sealed record ConsentGrantPage(
    IReadOnlyList<ConsentGrantDto> Items,
    string? NextCursor,
    bool GroupsTruncated) : Page<ConsentGrantDto>(Items, NextCursor);

/// <summary>A page of the grants of one container together with its separate pattern, catalog and deputy sections.</summary>
public sealed record ContainerGrantsResponse(
    IReadOnlyList<ConsentGrantDto> Items,
    string? NextCursor,
    IReadOnlyList<ConsentGrantDto>? PatternGrants,
    bool PatternGrantsTruncated,
    IReadOnlyList<object>? CatalogGrants,
    bool CatalogGrantsTruncated,
    IReadOnlyList<object>? Deputies) : Page<ConsentGrantDto>(Items, NextCursor);

/// <summary>
/// A page of virtual filters. The profiles of the caller's tenants come on the first page only (they are few and bounded by the same
/// row ceiling); later pages omit them.
/// </summary>
public sealed record VirtualFilterListPage(
    IReadOnlyList<object> Items,
    string? NextCursor,
    int? TotalCount,
    long Generation,
    IReadOnlyList<object>? Profiles) : Page<object>(Items, NextCursor, TotalCount);

/// <summary>A page of caller attribute definitions with the snapshot generation they were read from.</summary>
public sealed record CallerAttributeListPage(
    IReadOnlyList<object> Items,
    string? NextCursor,
    int? TotalCount,
    long Generation) : Page<object>(Items, NextCursor, TotalCount);
