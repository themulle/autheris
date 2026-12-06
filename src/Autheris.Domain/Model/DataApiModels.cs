namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Domain.Common;

public sealed record DatasetQueryRequest(
    TableIdentifier Table,
    IReadOnlyList<string>? SelectColumns = null,
    string? FilterExpression = null,
    string? OrderBy = null,
    int Limit = 50,
    int Offset = 0,
    string? Transport = null)
{
    /// <summary>Opt-in: also return the total row count under the caller's row policy and the client filter.</summary>
    public bool IncludeTotalCount { get; init; }

    /// <summary>Opaque keyset cursor (the <c>nextCursor</c> of the previous page); continues after that row in key order.</summary>
    public string? After { get; init; }
}

public sealed record DatasetColumnInfo(
    string Name,
    string Type,
    bool Masked);

public sealed record DatasetQueryEnvelope(
    string Dataset,
    int Count,
    int Offset,
    int Limit,
    bool HasMore,
    IReadOnlyList<DatasetColumnInfo> Columns,
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Data,
    bool Truncated = false)
{
    /// <summary>Total rows under the caller's row policy and the client filter; set only when requested.</summary>
    public long? TotalCount { get; init; }

    /// <summary>Keyset cursor of the next page; set only when more rows exist and the page is in declared key order.</summary>
    public string? NextCursor { get; init; }
}

/// <summary>The data source of the table cannot count rows on the governed path (cross-source tables); answered as 501.</summary>
public sealed class TotalCountUnavailableException : NotSupportedException
{
    public const string FixedMessage = "The total row count cannot be determined for this data source.";

    public TotalCountUnavailableException() : base(FixedMessage) { }
    public TotalCountUnavailableException(string message) : base(message) { }
    public TotalCountUnavailableException(string message, Exception innerException) : base(message, innerException) { }
}
