namespace Autheris.Api.Hosting;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;

/// <summary>
/// Host-owned route prefixes of the built-in modules. A module never declares its own prefix: the host assigns exactly one
/// prefix per module id (lowercase, ordinal). Every id without an entry stays under <c>/modules/{id}</c>, so a third-party
/// module can never obtain an <c>/api/v1/*</c> prefix.
/// </summary>
internal static class ModuleRoutePrefixes
{
    private const string DefaultNamespace = "/modules/";

    private static readonly FrozenDictionary<string, string> Map = Build();

    /// <summary>The fixed module id to prefix entries.</summary>
    internal static IReadOnlyDictionary<string, string> Entries => Map;

    /// <summary>The single route prefix the module with this id may use.</summary>
    internal static string For(string moduleId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(moduleId);
        var id = moduleId.ToLowerInvariant();
        return Map.TryGetValue(id, out var prefix) ? prefix : DefaultNamespace + id;
    }

    private static FrozenDictionary<string, string> Build()
    {
        var entries = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["dbt"] = ApiRoutes.DbtIntegration,
            ["lineage"] = ApiRoutes.Lineage,
            ["events"] = ApiRoutes.Cdc,
            ["dataproducts"] = ApiRoutes.DataProducts,
        };

        if (entries.Values.Distinct(StringComparer.Ordinal).Count() != entries.Count)
        {
            throw new InvalidOperationException("Module route prefixes must be unique per module.");
        }

        return entries.ToFrozenDictionary(StringComparer.Ordinal);
    }
}
