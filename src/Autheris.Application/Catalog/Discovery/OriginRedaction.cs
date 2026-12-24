namespace Autheris.Application.Catalog.Discovery;

using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Removes base objects the caller cannot see from resolved origin metadata (no placeholder, no count).</summary>
internal static class OriginRedaction
{
    public static bool IsVisible(DiscoveryObjectOrigin? origin, IReadOnlySet<TableIdentifier> visible) =>
        origin is not null
        && TableIdentifier.TryCreate(origin.Domain, origin.Schema, origin.Name, out var id)
        && visible.Contains(id);

    public static void CollectCandidates(ResolvedProductOrigin resolved, HashSet<TableIdentifier> into)
    {
        AddOrigin(resolved.Origin, into);
        if (resolved.Origins is not null)
        {
            foreach (var o in resolved.Origins)
            {
                AddOrigin(o, into);
            }
        }

        if (resolved.Definition is { } def)
        {
            foreach (var key in ProcedureProductMetadataResolver.EnumerateReferencedTableKeys(def))
            {
                if (def.TryResolveTable(key, out var id))
                {
                    into.Add(id);
                }
            }

            into.UnionWith(ProcedureProductMetadataResolver.EnumerateOutputSourceTables(def));
        }
    }

    public static ResolvedProductOrigin Redact(
        TableIdentifier productId,
        ResolvedProductOrigin resolved,
        IReadOnlySet<TableIdentifier> visible)
    {
        List<DiscoveryObjectOrigin>? origins = null;
        if (resolved.Origins is not null)
        {
            foreach (var o in resolved.Origins)
            {
                if (IsVisible(o, visible))
                {
                    (origins ??= []).Add(o);
                }
            }
        }

        DiscoveryObjectOrigin? origin;
        if (resolved.Definition is not null || resolved.Origins is null)
        {
            origin = IsVisible(resolved.Origin, visible) ? resolved.Origin : null;
        }
        else
        {
            origin = origins is { Count: 1 } ? origins[0] : null;
        }

        var referenced = ProcedureProductMetadataResolver.BuildReferencedTables(resolved.Definition, visible);
        var first = origin ?? origins?[0];
        var bucket = first is not null
            ? (first.Domain, first.Schema)
            : (productId.Domain, productId.Schema);
        var visibleSources = resolved.Definition is { } definition
            ? ProcedureProductMetadataResolver.EnumerateOutputSourceTables(definition).Where(visible.Contains).ToHashSet()
            : null;
        return resolved with { Origin = origin, Origins = origins, ReferencedTables = referenced, FacetBucket = bucket, VisibleSourceTables = visibleSources };
    }

    public static IReadOnlyList<TableIdentifier> Redact(IReadOnlyList<TableIdentifier> origins, IReadOnlySet<TableIdentifier> visible)
    {
        List<TableIdentifier>? kept = null;
        foreach (var o in origins)
        {
            if (visible.Contains(o))
            {
                (kept ??= []).Add(o);
            }
        }

        return kept ?? [];
    }

    private static void AddOrigin(DiscoveryObjectOrigin? origin, HashSet<TableIdentifier> into)
    {
        if (origin is not null && TableIdentifier.TryCreate(origin.Domain, origin.Schema, origin.Name, out var id))
        {
            into.Add(id);
        }
    }
}
