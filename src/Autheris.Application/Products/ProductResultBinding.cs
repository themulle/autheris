namespace Autheris.Application.Products;

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Ties a cached stage-1 result to the definition it was loaded under: the definition hash, the column classes and the masks of
/// the source columns. A result whose binding
/// differs from the current product (or carries none, such as one persisted before the binding existed) counts as not loaded.
/// </summary>
internal static class ProductResultBinding
{
    public static string Of(DataProduct product)
    {
        ArgumentNullException.ThrowIfNull(product);
        var text = product.DefinitionHash + "\n" + string.Join(
            "\n", product.Columns.OrderBy(static c => c.Name, StringComparer.Ordinal).Select(static c => $"{c.Name}\u001f{(int)c.Class}{(c.SourceProtection is null ? null : "\u001f" + c.SourceProtection)}"));
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>
    /// The state an attempt to load belongs to: the binding, the limits and the load settings. An attempt under other limits says nothing
    /// about the next one.
    /// </summary>
    public static string OfAttempt(DataProduct product) => $"{Of(product)}|{product.Limits}|{product.Load}";

    /// <summary>True when the source columns are masked by the same rules in both states, so a result of one holds the values of the other.</summary>
    public static bool SameSourceProtection(DataProduct one, DataProduct other) =>
        one.Columns.Count == other.Columns.Count &&
        one.Columns.All(c => other.Columns.Any(o => string.Equals(o.Name, c.Name, StringComparison.Ordinal) && string.Equals(o.SourceProtection, c.SourceProtection, StringComparison.Ordinal)));

    public static bool Matches(DataProduct product, string? binding) =>
        binding is not null && string.Equals(binding, Of(product), StringComparison.Ordinal);

    /// <summary>
    /// True when a read of <paramref name="table"/> now would still return rows of the state <paramref name="binding"/>: the stored product has it,
    /// its base objects are active, and the classes and masks its source columns have now are the stored ones. A classification of a base
    /// column reaches the stored product only with its next read, so the stored state alone does not tell. Writes nothing.
    /// </summary>
    public static async Task<bool> IsCurrentAsync(IServiceProvider services, TableIdentifier table, string? binding, CancellationToken ct)
    {
        if (!ProductSource.TryParse(table, out var schema, out var name)
            || services.GetService<IDataProductRepository>() is not { } products
            || await products.GetProductAsync(schema, name, ct).ConfigureAwait(false) is not { } product
            || product.Status == DataProductStatus.Retired || !Matches(product, binding))
        {
            return false;
        }

        if (services.GetService<IProductBaseObjectCheck>() is { } baseObjects && !await baseObjects.AllActiveAsync(product.BaseObjects, ct).ConfigureAwait(false))
        {
            return false;
        }

        return services.GetService<IProductCatalogColumns>() is not { } columns
            || ReferenceEquals(await new ProductColumnClassEscalator(columns).EscalateAsync(product.Columns, ct).ConfigureAwait(false), product.Columns);
    }
}
