namespace Autheris.Application.OData;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;

public sealed record ODataQueryResult(
    bool Success,
    int StatusCode,
    object Payload,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    int? RetryAfterSeconds = null,
    bool Truncated = false
)
{
    /// <summary><c>$apply</c>: the aggregation suppressed or merged groups below the minimum group size (signalled by header only).</summary>
    public bool GroupsSuppressed { get; init; }
}

/// <summary>
/// The system query options beyond the basic read: <c>$skiptoken</c> (signed keyset continuation), <c>$expand</c> (single-level navigation
/// over declared relations) and <c>$apply</c> (governed <c>groupby</c>/<c>aggregate</c>). Each value is the raw option text or null.
/// </summary>
public sealed record ODataQueryExtensions(string? SkipToken = null, string? Expand = null, string? Apply = null)
{
    public static readonly ODataQueryExtensions None = new();

    public bool IsEmpty => SkipToken is null && Expand is null && Apply is null;
}

public interface IODataHandler
{
    Task<string> GetMetadataCsdlAsync(ClaimsPrincipal? principal = null, CancellationToken ct = default);
    Task<object> GetServiceDocumentAsync(string serviceRootUrl, ClaimsPrincipal? principal = null, CancellationToken ct = default);

    /// <summary>
    /// Resolves a flat entity set name (as named in <c>$metadata</c>) to the table it stands for, within the caller's authorized table set;
    /// <c>null</c> when the caller has no table of that name.
    /// </summary>
    Task<TableIdentifier?> ResolveEntitySetAsync(ClaimsPrincipal? principal, string entitySetName, CancellationToken ct = default);
    Task<ODataQueryResult> ExecuteEntitySetQueryAsync(
        ClaimsPrincipal? principal,
        string serviceRootUrl,
        TableIdentifier table,
        int? top,
        int? skip,
        string? select,
        bool includeCount,
        IReadOnlyDictionary<string, string[]>? headers,
        string? orderBy = null,
        CancellationToken ct = default);

    Task<ODataQueryResult> ExecuteEntitySetQueryAsync(
        ClaimsPrincipal? principal,
        string serviceRootUrl,
        TableIdentifier table,
        int? top,
        int? skip,
        string? select,
        bool includeCount,
        IReadOnlyDictionary<string, string[]>? headers,
        string? orderBy,
        string? filter,
        CancellationToken ct = default);

    Task<ODataQueryResult> ExecuteEntitySetQueryAsync(
        ClaimsPrincipal? principal,
        string serviceRootUrl,
        TableIdentifier table,
        int? top,
        int? skip,
        string? select,
        bool includeCount,
        IReadOnlyDictionary<string, string[]>? headers,
        string? orderBy,
        string? filter,
        ODataQueryExtensions extensions,
        CancellationToken ct = default);
}
