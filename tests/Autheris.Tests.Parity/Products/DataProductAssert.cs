using System.Globalization;
using Autheris.Tests.Parity.Channels;
using Autheris.Tests.Parity.Infrastructure;
using Autheris.Tests.Parity.Invariant;
using Autheris.Tests.Parity.Seed;
using Xunit.Sdk;

namespace Autheris.Tests.Parity.Products;

/// <summary>What a product read must return for an allowed caller: the columns (request order), the masked columns and the ids of the rows.</summary>
public sealed record ProductExpectation(IReadOnlyList<string> Columns, IReadOnlyList<string> Masked, IReadOnlyList<int> Ids)
{
    public static IReadOnlyList<int> SalesIds(Func<SaleRow, bool>? filter = null) =>
        ParitySeed.Sales.Where(filter ?? (_ => true)).Select(s => s.Id).Order().ToList();
}

/// <summary>Oracle of the product rows: an allowed read, a denied read and the not-found uniformity of a denied read.</summary>
public static class DataProductAssert
{
    /// <summary>
    /// The read succeeded with exactly the expected columns, masking state and rows. A masked column must carry the mask flag where the channel reports one
    /// and must never carry the clear seed value; an unmasked column must carry the seed value.
    /// </summary>
    public static void Allowed(ProductRead read, ProductExpectation expected)
    {
        var r = read.Result;
        if (r.Status != 200 || ParityAssert.IsError(r))
        {
            throw new XunitException($"Expected an allowed read, got HTTP {r.Status} code '{r.Code}': {Snippet(r.RawBody)}");
        }

        var names = read.Columns.Select(c => c.Name).ToList();
        if (read.HasMaskFlags)
        {
            names.ShouldBeEqualIgnoringCase(expected.Columns, "column list");
        }
        else
        {
            names.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList().ShouldBeEqualIgnoringCase(expected.Columns.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList(), "column set");
        }

        foreach (var column in read.Columns.Where(c => c.Masked is not null))
        {
            var shouldBeMasked = expected.Masked.Contains(column.Name, StringComparer.OrdinalIgnoreCase);
            if (column.Masked != shouldBeMasked)
            {
                throw new XunitException($"Column '{column.Name}' masked flag is {column.Masked}, expected {shouldBeMasked}: {Snippet(r.RawBody)}");
            }
        }

        var ids = r.Rows.Select(row => Convert.ToInt32(Cell(row, "id"), CultureInfo.InvariantCulture)).Order().ToList();
        if (!ids.SequenceEqual(expected.Ids.Order()))
        {
            throw new XunitException($"Row ids differ: got [{string.Join(",", ids)}], expected [{string.Join(",", expected.Ids.Order())}]: {Snippet(r.RawBody)}");
        }

        foreach (var row in r.Rows)
        {
            var id = Convert.ToInt32(Cell(row, "id"), CultureInfo.InvariantCulture);
            foreach (var column in expected.Columns.Where(c => !string.Equals(c, "id", StringComparison.OrdinalIgnoreCase)))
            {
                var actual = Cell(row, column);
                var seed = Seed(id, column);
                var masked = expected.Masked.Contains(column, StringComparer.OrdinalIgnoreCase);
                if (masked && seed is not null && Same(actual, seed))
                {
                    throw new DeniedRequestSucceededException($"Masked column '{column}' of row {id} carries the clear value.");
                }

                if (!masked && !Same(actual, seed))
                {
                    throw new XunitException($"Column '{column}' of row {id} is '{actual}', expected '{seed}'.");
                }
            }
        }
    }

    /// <summary>
    /// The read was rejected (a 4xx or an error body) and returned no row. A success, with or without rows, is a hard failure: the product is not
    /// readable for this caller. <paramref name="notFoundReference"/> (the same read of a product that never existed) must be answered identically
    /// (uniform not found: no signal tells the caller that the product exists).
    /// </summary>
    public static void Denied(ProductRead read, ProductRead? notFoundReference = null)
    {
        var r = read.Result;
        if (r.Rows.Count > 0)
        {
            throw new DeniedRequestSucceededException($"A denied product read returned {r.Rows.Count} rows (HTTP {r.Status}).");
        }

        if (!ParityAssert.IsError(r))
        {
            throw new DeniedRequestSucceededException($"A denied product read succeeded (HTTP {r.Status}): {Snippet(r.RawBody)}");
        }

        // Trino answers with its protocol error names (PERMISSION_DENIED, ...), never with an Autheris code: its cells are compared by the decision
        // (rejected, no rows) and by the uniformity below, not by the Autheris code catalogue.
        if (!read.ProtocolCodes)
        {
            ParityAssert.StableCode(r);
        }

        if (notFoundReference is not null &&
            (r.Status != notFoundReference.Result.Status || !string.Equals(r.Code, notFoundReference.Result.Code, StringComparison.Ordinal)))
        {
            throw new XunitException(
                $"Not a uniform not-found: HTTP {r.Status} code '{r.Code}' differs from the answer for a product that never existed (HTTP {notFoundReference.Result.Status} code '{notFoundReference.Result.Code}').");
        }
    }

    /// <summary>
    /// The product cannot be served right now: no row, HTTP 503 (REST, WebSQL, Trino, OData) and the stable product code (the Trino protocol error
    /// name carries it too). The MCP envelope carries no HTTP status, and GraphQL answers a field error with HTTP 200 and the code in
    /// <c>errors[].extensions.code</c> (GraphQL over HTTP), so both are checked on the code alone.
    /// </summary>
    public static void Unavailable(string channel, ProductRead read, string productCode)
    {
        var r = read.Result;
        if (r.Rows.Count > 0)
        {
            throw new DeniedRequestSucceededException($"A product that cannot be served returned {r.Rows.Count} rows (HTTP {r.Status}).");
        }

        if (!ParityAssert.IsError(r))
        {
            throw new DeniedRequestSucceededException($"A product that cannot be served answered success (HTTP {r.Status}): {Snippet(r.RawBody)}");
        }

        var expectedCode = productCode;
        if (channel is not ("Mcp" or "GraphQl") && r.Status != 503)
        {
            throw new XunitException($"Expected HTTP 503 on {channel}, got HTTP {r.Status} code '{r.Code}': {Snippet(r.RawBody)}");
        }

        if (!string.Equals(r.Code, expectedCode, StringComparison.Ordinal))
        {
            throw new XunitException($"Expected code '{expectedCode}' on {channel}, got '{r.Code}' (HTTP {r.Status}): {Snippet(r.RawBody)}");
        }
    }

    /// <summary>
    /// The control read of a non-routing channel succeeded with rows: the caller and the transport work, so a rejected product read on that channel
    /// is a statement about products only.
    /// </summary>
    public static void ControlReadable(ProductRead control)
    {
        var r = control.Result;
        if (r.Status != 200 || ParityAssert.IsError(r) || r.Rows.Count == 0)
        {
            throw new XunitException($"The control read of a granted base table failed (HTTP {r.Status} code '{r.Code}', {r.Rows.Count} rows): {Snippet(r.RawBody)}");
        }
    }

    private static object? Cell(IReadOnlyDictionary<string, object?> row, string column) =>
        row.TryGetValue(column, out var v) ? v : throw new XunitException($"Column '{column}' missing in row [{string.Join(",", row.Keys)}].");

    /// <summary>The clear seed value of a column of a sales row (the products select columns of the sales seed only).</summary>
    private static object? Seed(int id, string column)
    {
        var sale = ParitySeed.Sales.First(s => s.Id == id);
        return column.ToLowerInvariant() switch
        {
            "id" => sale.Id,
            "region" => sale.Region,
            "amount" => sale.Amount,
            "qty" => sale.Qty,
            _ => throw new ArgumentOutOfRangeException(nameof(column), column, "No seed value for the column."),
        };
    }

    private static bool Same(object? actual, object? expected)
    {
        if (actual is null || expected is null)
        {
            return actual is null && expected is null;
        }

        var a = Convert.ToString(actual, CultureInfo.InvariantCulture);
        var e = Convert.ToString(expected, CultureInfo.InvariantCulture);
        return decimal.TryParse(a, NumberStyles.Float, CultureInfo.InvariantCulture, out var da) && decimal.TryParse(e, NumberStyles.Float, CultureInfo.InvariantCulture, out var de)
            ? Math.Abs(da - de) < 0.000001m
            : string.Equals(a, e, StringComparison.Ordinal);
    }

    private static void ShouldBeEqualIgnoringCase(this IReadOnlyList<string> actual, IReadOnlyList<string> expected, string what)
    {
        if (actual.Count != expected.Count || actual.Zip(expected).Any(p => !string.Equals(p.First, p.Second, StringComparison.OrdinalIgnoreCase)))
        {
            throw new XunitException($"The {what} differs: got [{string.Join(",", actual)}], expected [{string.Join(",", expected)}].");
        }
    }

    private static string Snippet(string body) => body.Length <= 300 ? body : body[..300] + "...";
}
