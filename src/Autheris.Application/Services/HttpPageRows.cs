namespace Autheris.Application.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>What a page after the first one says about the rows.</summary>
internal enum HttpPageVerdict
{
    /// <summary>It has rows.</summary>
    Rows = 0,

    /// <summary>It has none and says nothing else: the page before was the last one.</summary>
    End = 1,

    /// <summary>It has none and says something else, for example an error with status 200. The pages before would be a cut table.</summary>
    OtherAnswer = 2
}

/// <summary>Finds the rows element of an HTTP answer at the declared path and tells the end of the data from another answer.</summary>
internal static class HttpPageRows
{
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

    private static readonly HashSet<string> SuccessFlags = new(StringComparer.OrdinalIgnoreCase) { "success", "ok" };

    private static readonly HashSet<string> ErrorNames = new(StringComparer.OrdinalIgnoreCase) { "errors", "error", "fault" };

    private static readonly HashSet<string> StatusNames = new(StringComparer.OrdinalIgnoreCase) { "status", "code" };

    private static readonly HashSet<string> FailureTexts = new(StringComparer.OrdinalIgnoreCase) { "fail", "failed", "failure", "fault", "error" };

    /// <summary>
    /// An explicit null or an empty list answers the question: it is the end unless an object on the path, the root included, signals an error. When
    /// the element is missing (or is no list although the first page had one), the source did not answer it: that is the end only when every object
    /// on the path holds nothing but paging figures and the next element of the path, as in <c>{}</c> or <c>{"total": 200, "data": {}}</c>.
    /// </summary>
    public static HttpPageVerdict Judge(JsonElement root, HttpEndpointDescriptor descriptor, bool pagesAreLists)
    {
        if (TryFind(root, descriptor.JsonRootPath, out var rows))
        {
            if (rows.ValueKind == JsonValueKind.Null || (rows.ValueKind == JsonValueKind.Array && rows.GetArrayLength() == 0))
            {
                return SignalsAnError(root, descriptor.JsonRootPath) ? HttpPageVerdict.OtherAnswer : HttpPageVerdict.End;
            }

            if (rows.ValueKind == JsonValueKind.Array || !pagesAreLists)
            {
                return HttpPageVerdict.Rows;
            }
        }

        return IsPlainEndOfData(root, descriptor) ? HttpPageVerdict.End : HttpPageVerdict.OtherAnswer;
    }

    public static bool TryFind(JsonElement root, string? jsonRootPath, out JsonElement rows)
    {
        rows = root;
        foreach (var segment in RowsPath(jsonRootPath))
        {
            if (rows.ValueKind != JsonValueKind.Object || !rows.TryGetProperty(segment, out var next))
            {
                return false;
            }

            rows = next;
        }

        return true;
    }

    private static string[] RowsPath(string? jsonRootPath) =>
        (jsonRootPath ?? string.Empty).Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static bool SignalsAnError(JsonElement root, string? jsonRootPath)
    {
        var element = root;
        foreach (var segment in RowsPath(jsonRootPath))
        {
            if (element.EnumerateObject().Any(p => !string.Equals(p.Name, segment, StringComparison.Ordinal) && IsErrorSignal(p)))
            {
                return true;
            }

            element = element.GetProperty(segment);
        }

        return false;
    }

    private static bool IsErrorSignal(JsonProperty property)
    {
        var value = property.Value;
        return (SuccessFlags.Contains(property.Name) && value.ValueKind == JsonValueKind.False)
            || (ErrorNames.Contains(property.Name) && !IsEmpty(value))
            || (StatusNames.Contains(property.Name) && value.ValueKind switch
            {
                JsonValueKind.Number => value.GetDouble() >= 400,
                JsonValueKind.String => FailureTexts.Contains(value.GetString()!)
                    || (int.TryParse(value.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number >= 400),
                _ => false
            });
    }

    /// <summary>Null, false, 0, an empty text, list or object: the ways to say that there is no error.</summary>
    private static bool IsEmpty(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Null or JsonValueKind.False => true,
        JsonValueKind.Number => value.GetDouble() == 0,
        JsonValueKind.String => string.IsNullOrWhiteSpace(value.GetString()),
        JsonValueKind.Array => value.GetArrayLength() == 0,
        JsonValueKind.Object => !value.EnumerateObject().Any(),
        _ => false
    };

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

        return element.ValueKind == JsonValueKind.Object && element.EnumerateObject().All(p => SaysNothingButPaging(p, descriptor.Pagination));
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
}
