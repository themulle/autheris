namespace Autheris.GraphQL.Interceptors;

using System;
using Autheris.Domain.Model;
using Autheris.GraphQL.Catalog;
using Microsoft.Extensions.DependencyInjection;

public sealed partial class CostAndQuotaMiddleware
{
    /// <summary>
    /// Issue #1703: the table metadata lookup of this host's catalog schema (its <see cref="ICatalogTableMetadataLookup"/>), never a
    /// process-global one. Without the catalog module the aggregate cost falls back to the per-field defaults.
    /// </summary>
    internal static Func<string, TableMetadata?>? ResolveTableMetadataLookup(IServiceProvider? services) =>
        services?.GetService<ICatalogTableMetadataLookup>() is { } lookup ? lookup.GetTableMetadataForField : null;
}
