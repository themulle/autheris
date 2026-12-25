namespace Autheris.Application.Products;

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Model;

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

    public static bool Matches(DataProduct product, string? binding) =>
        binding is not null && string.Equals(binding, Of(product), StringComparison.Ordinal);
}
