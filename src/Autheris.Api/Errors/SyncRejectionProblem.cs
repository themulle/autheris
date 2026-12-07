namespace Autheris.Api.Errors;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Products.Sync;

/// <summary>
/// Problem extensions of a rejected Git sync commit (<c>PRODUCT_SYNC_REJECTED</c>, <c>HTTP_API_SYNC_REJECTED</c>): the machine-readable
/// <c>reason</c> and the index of the offending file. The reason is echoed only when it belongs to the closed reason sets
/// (<see cref="ProductSyncReasons"/>, <see cref="HttpApiSyncReasons"/>); any other value is dropped, never copied.
/// </summary>
internal static class SyncRejectionProblem
{
    private static readonly FrozenSet<string> KnownReasons = new[] { typeof(ProductSyncReasons), typeof(HttpApiSyncReasons) }
        .SelectMany(t => t.GetFields(BindingFlags.Public | BindingFlags.Static))
        .Where(f => f is { IsLiteral: true, IsInitOnly: false } && f.FieldType == typeof(string))
        .Select(f => (string)f.GetRawConstantValue()!)
        .ToFrozenSet(StringComparer.Ordinal);

    /// <summary>True when <paramref name="reason"/> is a member of the closed sync rejection reason sets.</summary>
    internal static bool IsKnownReason(string? reason) => reason is not null && KnownReasons.Contains(reason);

    /// <summary>The <c>reason</c> (closed set only) and <c>fileIndex</c> (non-negative only) extensions of a rejection.</summary>
    internal static Dictionary<string, object?> Extensions(string? reason, int? fileIndex)
    {
        var extensions = new Dictionary<string, object?>(2, StringComparer.Ordinal);
        if (IsKnownReason(reason))
        {
            extensions["reason"] = reason;
        }

        if (fileIndex is >= 0)
        {
            extensions["fileIndex"] = fileIndex.Value;
        }

        return extensions;
    }
}
