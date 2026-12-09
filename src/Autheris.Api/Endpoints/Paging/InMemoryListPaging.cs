namespace Autheris.Api.Endpoints.Paging;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Api.Errors;
using Autheris.Application.Common.Paging;
using Microsoft.AspNetCore.Http;

/// <summary>
/// The query side of a list route that loads its rows in memory: the bound page request, the cursor binding and the decoded
/// position. The route authorizes and filters its rows first, then slices them with <see cref="Slice{T, TOut}"/>.
/// </summary>
internal sealed class InMemoryListPaging
{
    /// <summary>Most authorized rows one request may slice; a larger set is refused instead of being walked unbounded.</summary>
    internal const int MaxRows = Autheris.Modules.Abstractions.ModuleListPage.RowCeiling;

    private readonly HttpContext _context;

    private InMemoryListPaging(HttpContext context, PageRequest page, ListCursorBinding binding, string? position)
    {
        _context = context;
        Page = page;
        Binding = binding;
        Position = position;
    }

    public PageRequest Page { get; }

    public ListCursorBinding Binding { get; }

    /// <summary>The decoded last key (or offset) of the previous page, or <see langword="null"/> for the first page.</summary>
    public string? Position { get; }

    /// <summary>Binds <c>cursor</c> and <c>limit</c>, refuses retired names, and verifies the cursor against the caller, route and filter.</summary>
    public static bool TryRead(
        HttpContext context,
        string routeId,
        out InMemoryListPaging query,
        out IResult? problem,
        params string[] retiredNames)
    {
        query = null!;
        if (!PageRequestBinder.TryBind(context.Request, PagingLimits.Standard, out var page, out problem, retiredNames))
        {
            return false;
        }

        if (!context.TryCreateBinding(routeId, out var binding, out problem))
        {
            return false;
        }

        if (!context.TryUnwrapCursor(page.Cursor, binding, out var position, out problem))
        {
            return false;
        }

        query = new InMemoryListPaging(context, page, binding, position);
        return true;
    }

    /// <summary>Refuses an authorized row set above <see cref="MaxRows"/>.</summary>
    public static IResult? CheckCeiling(HttpContext context, int authorizedRows) =>
        authorizedRows > MaxRows
            ? ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, "The list is too large to page; narrow it with a filter.", context)
            : null;

    /// <summary>
    /// Slices the already authorized rows: total order by the ordinal <paramref name="key"/> (it must be unique, so end it with the id),
    /// strictly after the cursor position, <c>limit</c> rows. <c>totalCount</c> is the size of the authorized set.
    /// </summary>
    public Page<TOut> Slice<T, TOut>(IEnumerable<T> authorized, Func<T, string> key, Func<T, TOut> project, bool withTotal = false)
    {
        var ordered = authorized.Select(row => (Key: key(row), Row: row)).OrderBy(static r => r.Key, StringComparer.Ordinal).ToList();
        var window = new List<TOut>(Page.Limit);
        string? lastKey = null;
        var hasMore = false;
        foreach (var (rowKey, row) in ordered)
        {
            if (Position is not null && string.CompareOrdinal(rowKey, Position) <= 0)
            {
                continue;
            }

            if (window.Count == Page.Limit)
            {
                hasMore = true;
                break;
            }

            window.Add(project(row));
            lastKey = rowKey;
        }

        return new Page<TOut>(window, hasMore ? NextCursor(lastKey) : null, withTotal ? ordered.Count : null);
    }

    /// <summary>Wraps a position into the signed cursor of this request's binding.</summary>
    public string? NextCursor(string? position) => _context.WrapNextCursor(position, Binding);
}
