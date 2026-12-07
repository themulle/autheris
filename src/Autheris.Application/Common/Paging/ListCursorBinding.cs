namespace Autheris.Application.Common.Paging;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// The request context a list cursor is bound to. A cursor issued for one tenant, caller, route or filter set is
/// rejected on any other.
/// </summary>
/// <param name="TenantId">Tenant of the authenticated caller (from the security context, never from the request).</param>
/// <param name="CallerId">Stable identity of the authenticated caller (user SID or client id).</param>
/// <param name="RouteId">Stable identifier of the list route.</param>
/// <param name="FilterHash">Result of <see cref="ComputeFilterHash"/> over the non-paging query.</param>
public sealed record ListCursorBinding(string TenantId, string CallerId, string RouteId, string FilterHash)
{
    private static readonly string[] ExcludedKeys = ["cursor", "limit"];

    /// <summary>
    /// SHA-256 over the sorted, length-delimited non-paging query pairs. <c>cursor</c> and <c>limit</c> are excluded,
    /// key order does not matter, key case does not matter, and repeated keys are all included.
    /// </summary>
    public static string ComputeFilterHash(IEnumerable<KeyValuePair<string, string?>> parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);

        var pairs = new List<(string Key, string Value)>();
        foreach (var (key, value) in parameters)
        {
            if (string.IsNullOrEmpty(key) || IsExcluded(key))
            {
                continue;
            }

            pairs.Add((key.ToLowerInvariant(), value ?? string.Empty));
        }

        pairs.Sort(static (a, b) =>
        {
            var byKey = string.CompareOrdinal(a.Key, b.Key);
            return byKey != 0 ? byKey : string.CompareOrdinal(a.Value, b.Value);
        });

        var sb = new StringBuilder("fh1");
        foreach (var (key, value) in pairs)
        {
            AppendField(sb, key);
            AppendField(sb, value);
        }

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
    }

    private static bool IsExcluded(string key)
    {
        foreach (var excluded in ExcludedKeys)
        {
            if (string.Equals(excluded, key, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static void AppendField(StringBuilder sb, string value) =>
        sb.Append('|').Append(value.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value);
}
