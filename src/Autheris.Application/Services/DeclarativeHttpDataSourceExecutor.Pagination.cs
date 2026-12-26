namespace Autheris.Application.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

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

    // Numbers around the rows, and the flags and links that say that no page follows.
    private static readonly HashSet<string> PagingFigures = new(StringComparer.OrdinalIgnoreCase)
    {
        "total", "totalCount", "total_count", "totalPages", "total_pages", "count", "page", "pageNumber", "page_number", "pageSize", "page_size", "limit", "offset", "size"
    };

    private static readonly HashSet<string> MorePagesFlags = new(StringComparer.OrdinalIgnoreCase) { "hasMore", "has_more", "hasNext", "has_next" };

    private static readonly HashSet<string> NextPageNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "next", "nextCursor", "next_cursor", "nextLink", "next_link", "@odata.nextLink"
    };

    private static string[] RowsPath(string? jsonRootPath) =>
        (jsonRootPath ?? string.Empty).Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>
    /// True when a later page has no rows element (or null there, or no list although the first page had one) and nothing speaks against the end of the data: every object on the declared
    /// path, from the root on, holds only paging figures and the next element of the path, as in <c>{}</c> or <c>{"total": 200, "data": {}}</c>.
    /// The pages before had the rows element, so anything else is another answer, for example an error body with status 200, and fails.
    /// </summary>
    private bool LeavesTheRowsOut(JsonElement root, HttpEndpointDescriptor descriptor, DataSourceExecutionContext context, int page, bool pagesAreLists)
    {
        if (TryFindRows(root, descriptor.JsonRootPath, out var rows)
            && (pagesAreLists ? rows.ValueKind == JsonValueKind.Array : rows.ValueKind != JsonValueKind.Null))
        {
            return false;
        }

        if (IsPlainEndOfData(root, descriptor))
        {
            return true;
        }

        _logger.LogWarning("Page {Page} of table '{Table}' does not contain the declared rows element.", page + 1, context.Metadata.Identifier);
        throw new Autheris.Domain.Exceptions.HttpUpstreamException(HttpStatusCode.BadGateway);
    }

    private static bool IsPlainEndOfData(JsonElement root, HttpEndpointDescriptor descriptor)
    {
        var element = root;
        foreach (var segment in RowsPath(descriptor.JsonRootPath))
        {
            if (element.ValueKind != JsonValueKind.Object
                || !element.EnumerateObject().All(p => string.Equals(p.Name, segment, StringComparison.Ordinal) || SaysNothingButPaging(p, descriptor.Pagination)))
            {
                return false;
            }

            if (!element.TryGetProperty(segment, out var next))
            {
                return true;
            }

            element = next;
        }

        return element.ValueKind == JsonValueKind.Null
            || (element.ValueKind == JsonValueKind.Object && element.EnumerateObject().All(p => SaysNothingButPaging(p, descriptor.Pagination)));
    }

    private static bool SaysNothingButPaging(JsonProperty property, HttpPaginationConfig? config) => property.Value.ValueKind switch
    {
        JsonValueKind.Number => PagingFigures.Contains(property.Name),
        JsonValueKind.False => MorePagesFlags.Contains(property.Name),
        JsonValueKind.Null => PagingFigures.Contains(property.Name) || NamesTheNextPage(property.Name, config),
        JsonValueKind.String => property.Value.GetString()!.Length == 0 && NamesTheNextPage(property.Name, config),
        _ => false
    };

    private static bool NamesTheNextPage(string name, HttpPaginationConfig? config) =>
        NextPageNames.Contains(name)
        || string.Equals(name, config?.NextCursorJsonPath, StringComparison.Ordinal)
        || string.Equals(name, config?.NextLinkJsonPath, StringComparison.Ordinal);

    /// <summary>
    /// Asks the source for the page after <c>maxPages</c> full ones. No rows, the last page again or 404 mean that the table is complete. Rows, and
    /// every other failure of this request, mean that it may not be: the caller then reports the page limit, which is what the operator can change.
    /// </summary>
    private async Task<bool> HasRowsAfterTheLimitAsync(
        HttpClient client,
        HttpEndpointDescriptor descriptor,
        HttpPaginationConfig config,
        DataSourceExecutionContext context,
        int pageIndex,
        bool pagesAreLists,
        string? lastFingerprint,
        CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (DeclaredPageTimeout(descriptor) is { } limit)
        {
            timeoutCts.CancelAfter(limit);
        }

        try
        {
            var url = BuildPageUrl(descriptor, config, context, pageIndex, currentCursor: null);
            await ValidateDestinationUrl(url, timeoutCts.Token);
            using var response = await SendWithAuthAndRetryAsync(client, () => new HttpRequestMessage(new HttpMethod(descriptor.Method ?? "GET"), url), descriptor, context, timeoutCts.Token);
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return false;
            }

            ThrowIfUpstreamFailed(response);
            await using var stream = await response.Content.ReadAsStreamAsync(timeoutCts.Token);
            using var jsonDoc = await JsonDocument.ParseAsync(stream, cancellationToken: timeoutCts.Token);
            if (LeavesTheRowsOut(jsonDoc.RootElement, descriptor, context, config.MaxPages, pagesAreLists))
            {
                return false;
            }

            var rows = ExtractRowsFromJson(jsonDoc.RootElement, descriptor.JsonRootPath);
            return rows.Count > 0
                && !string.Equals(ComputeFirstRowFingerprint(rows[0], context.Metadata.PrimaryKeyColumns, descriptor.PrimaryKeyField), lastFingerprint, StringComparison.Ordinal);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested
            && ex is HttpRequestException or OperationCanceledException or JsonException or IOException
                or Autheris.Domain.Exceptions.GatewaySecurityException { ErrorCode: ResponseSizeLimitingHandler.ErrorCode })
        {
            _logger.LogWarning(ex, "The page after the page limit of table '{Table}' could not be read.", context.Metadata.Identifier);
            return true;
        }
    }
}
