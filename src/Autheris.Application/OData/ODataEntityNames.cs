namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The OData EntityType/EntitySet names of one set of tables. The name of a table is <c>{domain}_{schema}_{table}</c>; because the parts
/// may contain <c>_</c> themselves, two tables can share that name (<c>sales_eu.public.orders</c> and <c>sales.eu_public.orders</c>). Every
/// table of such a collision gets a stable suffix <c>_{hash}</c> (the first 8 hex digits of the SHA-256 of its lower-cased identifier), which
/// depends only on the identifier and not on the order of the set. Collisions are detected case-insensitively, as the flat entity set route
/// matches names case-insensitively.
/// <para>
/// The set is the caller's authorized table set, the same one <c>$metadata</c>, the service document and the flat route resolver are built
/// from, so a suffix appears only because of a table the caller can see: a table the caller cannot see never changes a visible name.
/// A name that still collides after suffixing (a pathological hash clash) is left out instead of being emitted twice.
/// </para>
/// </summary>
public sealed class ODataEntityNames
{
    private const int SuffixBytes = 4;

    private readonly Dictionary<TableIdentifier, string> _nameOf;
    private readonly Dictionary<string, TableIdentifier> _tableOf;

    private ODataEntityNames(Dictionary<TableIdentifier, string> nameOf, Dictionary<string, TableIdentifier> tableOf)
    {
        _nameOf = nameOf;
        _tableOf = tableOf;
    }

    /// <summary>
    /// The unsuffixed name <c>{domain}_{schema}_{table}</c>. A data product is named by its short name (<c>products_{schema}_{name}</c>), so
    /// the domain schema hash of its catalog identity never appears in a document; the collision suffix still hashes the catalog identity.
    /// </summary>
    public static string BaseName(TableIdentifier table) =>
        Autheris.Application.Catalog.CatalogObjectNames.TryShortParts(table, out var schema, out var name) && schema is not null
            ? $"{Autheris.Application.Products.ProductSource.Name}_{schema}_{name}"
            : $"{table.Domain}_{table.Schema}_{table.TableName}";

    /// <summary>The name a table gets when its base name collides within the set.</summary>
    public static string SuffixedName(TableIdentifier table)
    {
        var canonical = $"{table.Domain}\n{table.Schema}\n{table.TableName}".ToLowerInvariant();
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(Encoding.UTF8.GetBytes(canonical), hash);
        return $"{BaseName(table)}_{Convert.ToHexStringLower(hash[..SuffixBytes])}";
    }

    public static ODataEntityNames For(IReadOnlyList<TableMetadata> tables)
    {
        ArgumentNullException.ThrowIfNull(tables);

        var identifiers = new List<TableIdentifier>(tables.Count);
        var distinct = new HashSet<TableIdentifier>();
        var baseCounts = new Dictionary<string, int>(tables.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var table in tables)
        {
            if (distinct.Add(table.Identifier))
            {
                identifiers.Add(table.Identifier);
                var baseName = BaseName(table.Identifier);
                baseCounts[baseName] = baseCounts.GetValueOrDefault(baseName) + 1;
            }
        }

        var names = new string[identifiers.Count];
        var suffixed = new bool[identifiers.Count];
        for (var i = 0; i < identifiers.Count; i++)
        {
            var baseName = BaseName(identifiers[i]);
            suffixed[i] = baseCounts[baseName] > 1;
            names[i] = suffixed[i] ? SuffixedName(identifiers[i]) : baseName;
        }

        // A suffixed name may equal the base name of another table; that table is suffixed as well.
        var finalCounts = CountNames(names);
        for (var i = 0; i < identifiers.Count; i++)
        {
            if (!suffixed[i] && finalCounts[names[i]] > 1)
            {
                names[i] = SuffixedName(identifiers[i]);
                suffixed[i] = true;
            }
        }

        finalCounts = CountNames(names);
        var nameOf = new Dictionary<TableIdentifier, string>(identifiers.Count);
        var tableOf = new Dictionary<string, TableIdentifier>(identifiers.Count, StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < identifiers.Count; i++)
        {
            if (finalCounts[names[i]] == 1)
            {
                nameOf[identifiers[i]] = names[i];
                tableOf[names[i]] = identifiers[i];
            }
        }

        return new ODataEntityNames(nameOf, tableOf);
    }

    /// <summary>The entity name of <paramref name="table"/>, or <c>null</c> when the table is not part of the set.</summary>
    public string? NameOf(TableIdentifier table) => _nameOf.GetValueOrDefault(table);

    /// <summary>Resolves an entity set name (case-insensitive) to its table; false when no table of the set has that name.</summary>
    public bool TryResolve(string entitySetName, out TableIdentifier table) => _tableOf.TryGetValue(entitySetName, out table);

    private static Dictionary<string, int> CountNames(string[] names)
    {
        var counts = new Dictionary<string, int>(names.Length, StringComparer.OrdinalIgnoreCase);
        foreach (var name in names)
        {
            counts[name] = counts.GetValueOrDefault(name) + 1;
        }

        return counts;
    }
}
