namespace Autheris.Application.Products;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>One page of a product listing. <see cref="NextAfter"/> is an opaque cursor and null only when the repository is exhausted.</summary>
public sealed record ProductListPage<T>(IReadOnlyList<T> Items, string? NextAfter);

/// <summary>
/// The shared scan of the product listings. Visibility is decided per product, so a page is filled from the repository in key order
/// and every row is judged by the caller's selector. The cursor is the scan position (the key of the last row examined, visible or not),
/// protected and bound to the tenant and the caller, so it never reveals a row the caller may not see. Each request examines at most
/// <see cref="MaxScanRows"/> rows; when that budget runs out first the page is returned short, possibly empty, with a cursor that
/// continues the scan, so the listing is complete and never ends before the repository is exhausted.
/// </summary>
internal static class ProductListScan
{
    /// <summary>The most repository rows one request examines (each may cost an access decision).</summary>
    internal const int MaxScanRows = 200;

    internal const int MaxPageSize = 200;

    /// <exception cref="InvalidCursorException">The cursor is malformed, tampered, or was issued to another tenant or caller.</exception>
    internal static async Task<ProductListPage<T>> ScanAsync<T>(
        IDataProductRepository products,
        IProductCursorProtector? cursors,
        ProductCaller caller,
        string? cursor,
        int limit,
        Func<DataProduct, CancellationToken, ValueTask<T?>> select,
        CancellationToken ct)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(cursors, nameof(cursors));
        var size = Math.Clamp(limit, 1, MaxPageSize);
        var position = string.IsNullOrEmpty(cursor) ? null : Open(cursors, caller, cursor);
        var items = new List<T>(size);
        var scanned = 0;

        while (items.Count < size && scanned < MaxScanRows)
        {
            var fetch = Math.Min(size, MaxScanRows - scanned);
            var page = await products.ListProductsAsync(caller.Tenant, position, fetch, ct).ConfigureAwait(false);
            foreach (var product in page)
            {
                position = $"{product.Schema}/{product.Name}";
                scanned++;
                if (await select(product, ct).ConfigureAwait(false) is { } item)
                {
                    items.Add(item);
                    if (items.Count == size)
                    {
                        return new ProductListPage<T>(items, Seal(cursors, caller, position));
                    }
                }
            }

            if (page.Count < fetch)
            {
                return new ProductListPage<T>(items, null);
            }
        }

        // The budget ran out before the page was full: continue the scan from the last row examined.
        return new ProductListPage<T>(items, position is null ? null : Seal(cursors, caller, position));
    }

    private static string Seal(IProductCursorProtector cursors, ProductCaller caller, string position) =>
        cursors.Protect(Binding(caller) + position);

    private static string Open(IProductCursorProtector cursors, ProductCaller caller, string cursor)
    {
        if (!cursors.TryUnprotect(cursor, out var payload))
        {
            throw new InvalidCursorException(InvalidCursorException.UniformMessage);
        }

        var binding = Binding(caller);
        if (!payload.StartsWith(binding, StringComparison.Ordinal) || payload.Length == binding.Length)
        {
            throw new InvalidCursorException(InvalidCursorException.UniformMessage);
        }

        return payload[binding.Length..];
    }

    // Length-prefixed so no tenant or caller id can be read as a different pair.
    private static string Binding(ProductCaller caller) =>
        string.Create(CultureInfo.InvariantCulture, $"v1|{caller.Tenant.Value.Length}:{caller.Tenant.Value}|{caller.Sid.Value.Length}:{caller.Sid.Value}|");
}
