namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

/// <summary>
/// What the dbt importers state about their catalog writes (<see cref="TableMetadata.WriteIntent"/>). The catalog upsert merges every write
/// with the stored state inside its transaction; these intents tell it which fields the importer decided itself. Writes that only carry the
/// stored state forward (a governance import, an applied proposal, an orphan deactivation) keep the default intent: they change nothing the
/// merge would have to take from the writer.
/// </summary>
internal static class DbtCatalogWriteIntents
{
    /// <summary>
    /// The manifest sync: the writer computed the model identity (dbt unique id, object kind, source type, titles, descriptions, source
    /// marker, column titles and meta) and the non-personal flag with its own rules, so the upsert takes them as given.
    /// </summary>
    public static CatalogWriteIntent ManifestSync { get; } = new()
    {
        IncomingOwnsModelIdentity = true,
        IncomingDecidesNonPersonal = true
    };

    /// <summary>The semantic manifest import: it lifts only the deactivation it wrote itself (see <see cref="CatalogActivationOrigins.SemanticImport"/>).</summary>
    public static CatalogWriteIntent SemanticImport { get; } = new() { ActivationOrigin = CatalogActivationOrigins.SemanticImport };

    /// <summary>The source marker of a table the semantic manifest import deactivates, so that only this import lifts it again.</summary>
    public static IReadOnlyDictionary<string, string> WithSemanticDeactivationMarker(IReadOnlyDictionary<string, string>? meta)
    {
        var copy = meta is not null
            ? new Dictionary<string, string>(meta, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        copy[CatalogActivationOrigins.MetaKey] = CatalogActivationOrigins.SemanticImport;
        return copy;
    }

    /// <summary>The deactivation write of a virtual table whose model left the manifest: inactive, marked with the import's origin.</summary>
    public static TableMetadata Deactivated(TableMetadata current) => current with
    {
        Table = current.Table with { IsActive = false, SourceMeta = WithSemanticDeactivationMarker(current.Table.SourceMeta) },
        WriteIntent = SemanticImport
    };
}
