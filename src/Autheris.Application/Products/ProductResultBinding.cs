namespace Autheris.Application.Products;

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Model;

/// <summary>
/// Ties a cached stage-1 result to the definition it was loaded under: the definition hash and the column classes. A result whose binding
/// differs from the current product (or carries none, such as one persisted before the binding existed) counts as not loaded.
/// </summary>
internal static class ProductResultBinding
{
    public static string Of(DataProduct product)
    {
        ArgumentNullException.ThrowIfNull(product);
        var text = product.DefinitionHash + "\n" + string.Join(
            "\n", product.Columns.OrderBy(static c => c.Name, StringComparer.Ordinal).Select(static c => $"{c.Name}\u001f{(int)c.Class}"));
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>
    /// The state an attempt to load belongs to: the binding, the limits and the load settings. An attempt under other limits says nothing
    /// about the next one.
    /// </summary>
    public static string OfAttempt(DataProduct product) => $"{Of(product)}|{product.Limits}|{product.Load}";

    public static bool Matches(DataProduct product, string? binding) =>
        binding is not null && string.Equals(binding, Of(product), StringComparison.Ordinal);
}
