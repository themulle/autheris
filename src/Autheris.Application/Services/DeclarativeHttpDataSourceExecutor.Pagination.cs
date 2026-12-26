namespace Autheris.Application.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.Json;
using Autheris.Domain.Model;

public sealed partial class DeclarativeHttpDataSourceExecutor
{
    private static bool IsConfiguredPaginationParameter(HttpEndpointDescriptor descriptor, string normalizedName)
    {
        if (descriptor.Pagination is not { Strategy: not HttpPaginationStrategy.None } pagination)
        {
            return false;
        }

        var effectivePageParam = pagination.Strategy switch
        {
            HttpPaginationStrategy.OffsetLimit => pagination.PageParamName ?? "offset",
            HttpPaginationStrategy.PageNumber => pagination.PageParamName ?? "page",
            HttpPaginationStrategy.Cursor => pagination.PageParamName ?? "cursor",
            _ => pagination.PageParamName
        };

        if (!string.IsNullOrWhiteSpace(effectivePageParam) &&
            string.Equals(NormalizeParameterName(effectivePageParam), normalizedName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var effectiveSizeParam = pagination.Strategy switch
        {
            HttpPaginationStrategy.OffsetLimit => pagination.SizeParamName ?? "limit",
            HttpPaginationStrategy.PageNumber => pagination.SizeParamName ?? "size",
            _ => pagination.SizeParamName
        };

        return !string.IsNullOrWhiteSpace(effectiveSizeParam) &&
               string.Equals(NormalizeParameterName(effectiveSizeParam), normalizedName, StringComparison.OrdinalIgnoreCase);
    }

    private static string ComputeFirstRowFingerprint(
        IReadOnlyDictionary<string, object?> firstRow,
        IReadOnlyList<string> primaryKeyColumns,
        string? fallbackPrimaryKeyField)
    {
        IReadOnlyList<string>? keyCols = primaryKeyColumns.Count > 0
            ? primaryKeyColumns
            : (!string.IsNullOrWhiteSpace(fallbackPrimaryKeyField) ? [fallbackPrimaryKeyField] : null);

        if (keyCols is { Count: > 0 } && TryBuildKeyFingerprint(firstRow, keyCols, out var keyFingerprint))
        {
            return keyFingerprint;
        }

        return BuildRowFingerprint(firstRow);
    }

    private static bool TryBuildKeyFingerprint(
        IReadOnlyDictionary<string, object?> row,
        IReadOnlyList<string> keyColumns,
        out string fingerprint)
    {
        var sb = new StringBuilder("K:");
        var matchedAny = false;
        foreach (var col in keyColumns)
        {
            if (!TryFindValueIgnoreCase(row, col, out var val))
            {
                fingerprint = string.Empty;
                return false;
            }

            matchedAny = true;
            AppendToken(sb, col.ToUpperInvariant());
            sb.Append('=');
            AppendValueToken(sb, val);
            sb.Append(';');
        }

        fingerprint = sb.ToString();
        return matchedAny;
    }

    private static bool TryFindValueIgnoreCase(
        IReadOnlyDictionary<string, object?> row,
        string key,
        out object? value)
    {
        if (row.TryGetValue(key, out value))
        {
            return true;
        }

        foreach (var (k, v) in row)
        {
            if (string.Equals(k, key, StringComparison.OrdinalIgnoreCase))
            {
                value = v;
                return true;
            }
        }

        value = null;
        return false;
    }

    private static string BuildRowFingerprint(IReadOnlyDictionary<string, object?> row)
    {
        var keys = new List<string>(row.Keys);
        keys.Sort(StringComparer.OrdinalIgnoreCase);

        var sb = new StringBuilder("R:");
        foreach (var key in keys)
        {
            AppendToken(sb, key.ToUpperInvariant());
            sb.Append('=');
            AppendValueToken(sb, row[key]);
            sb.Append(';');
        }

        return sb.ToString();
    }

    private static void AppendValueToken(StringBuilder sb, object? value)
    {
        switch (value)
        {
            case null:
                sb.Append("N:");
                break;
            case bool b:
                sb.Append(b ? "B:1" : "B:0");
                break;
            case int i:
                sb.Append("I:");
                sb.Append(i.ToString(CultureInfo.InvariantCulture));
                break;
            case long l:
                sb.Append("I:");
                sb.Append(l.ToString(CultureInfo.InvariantCulture));
                break;
            case double d:
                sb.Append("D:");
                sb.Append(d.ToString("R", CultureInfo.InvariantCulture));
                break;
            case decimal dec:
                sb.Append("D:");
                sb.Append(dec.ToString(CultureInfo.InvariantCulture));
                break;
            default:
                sb.Append("S:");
                AppendToken(sb, Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty);
                break;
        }
    }

    private static void AppendToken(StringBuilder sb, string text)
    {
        sb.Append(text.Length.ToString(CultureInfo.InvariantCulture));
        sb.Append(':');
        sb.Append(text);
    }

    /// <summary>The time limit a page has of its own; null when none was declared (<see cref="HttpEndpointDescriptor.Timeout"/>).</summary>
    internal static TimeSpan? DeclaredPageTimeout(HttpEndpointDescriptor descriptor) =>
        descriptor.Timeout > TimeSpan.Zero && descriptor.Timeout != HttpEndpointDescriptor.DefaultTimeout ? descriptor.Timeout : null;

    private static readonly HashSet<string> PagingFigures = new(StringComparer.OrdinalIgnoreCase)
    {
        "total", "totalCount", "total_count", "totalPages", "total_pages", "count", "page", "pageNumber", "page_number", "pageSize", "page_size", "limit", "offset", "size"
    };

    /// <summary>An answer without a rows element that says nothing else, such as <c>{}</c> or <c>{"total": 200, "page": 3}</c>.</summary>
    private static bool HoldsPagingFiguresOnly(JsonElement element) =>
        element.ValueKind == JsonValueKind.Object
        && element.EnumerateObject().All(static p => PagingFigures.Contains(p.Name) && p.Value.ValueKind is JsonValueKind.Number or JsonValueKind.Null);
}
