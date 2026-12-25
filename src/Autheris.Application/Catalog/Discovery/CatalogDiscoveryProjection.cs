namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Projects <see cref="DiscoveryObject"/> records into existing REST/Application catalog DTOs.
/// </summary>
public static class CatalogDiscoveryProjection
{
    public static CatalogDatasetSummary ToDatasetSummary(DiscoveryObject obj, string? language) =>
        new(
            DatasetId: CatalogObjectNames.ShortName(obj.Domain, obj.Schema, obj.Name),
            Domain: obj.Domain,
            Schema: obj.Schema,
            Table: obj.Name,
            SourceType: obj.Kind.ToWire(),
            Sensitivity: obj.Sensitivity,
            Description: obj.Description,
            IsActive: true,
            DisplayName: obj.DisplayName,
            Language: language);

    public static CatalogDatasetDetail ToDatasetDetail(DiscoveryObject obj, string? language)
    {
        // #805/#807: keys, indexes and required filters as projected for this caller by the discovery core.
        var shape = obj.QueryShape ?? DiscoveryQueryShape.Empty;
        var primaryKeys = new HashSet<string>(shape.PrimaryKeyColumns, StringComparer.OrdinalIgnoreCase);
        // Only a column the caller can see is listed: a denied column and every column of an ungranted object are omitted.
        var columns = DiscoveryColumnVisibility.VisibleColumns(obj).Select(c => new CatalogColumnDetail(
            Name: c.Name,
            Type: c.DataType,
            Sensitivity: c.Pii ? "Sensitive" : "Public",
            MaskingState: c.State switch
            {
                DiscoveryColumnState.Clear => "Clear",
                DiscoveryColumnState.Masked => "Masked",
                _ => throw new InvalidOperationException("A column that is not visible must never be projected.")
            },
            IsPrimaryKey: primaryKeys.Contains(c.Name), IsPiiIndicator: c.Pii,
            DisplayName: obj.HiddenTextColumns.Contains(c.Name) ? null : (c.DisplayName ?? c.Name),
            Description: obj.HiddenTextColumns.Contains(c.Name) ? null : c.Description,
            Classifications: c.Classifications, ClearRequestable: c.ClearRequestable,
            Role: c.Role?.ToWire())).ToList();

        return new CatalogDatasetDetail(
            DatasetId: CatalogObjectNames.ShortName(obj.Domain, obj.Schema, obj.Name),
            Domain: obj.Domain,
            Schema: obj.Schema,
            Table: obj.Name,
            Columns: columns,
            PrimaryKeys: shape.PrimaryKeyColumns,
            Sensitivity: obj.Sensitivity,
            IsActive: true,
            Indexes: shape.Indexes,
            DisplayName: obj.DisplayName,
            Description: obj.Description,
            LongDescription: null,
            Language: language,
            // Issue #390 contract: parallel to PrimaryKeys, null unless a column is descending.
            PrimaryKeyDirections: KeyDirections.AnyDescending(shape.PrimaryKeyDirections) ? KeyDirections.ToWire(shape.PrimaryKeyDirections) : null,
            RequiredFilterColumns: shape.RequiredFilterColumns.Count == 0 ? null : shape.RequiredFilterColumns,
            RequiredFilterColumnGroups: shape.RequiredFilterColumnGroups.Count == 0 ? null : shape.RequiredFilterColumnGroups,
            Kind: obj.Kind.ToWire(),
            SourceDescription: obj.SourceDescription,
            SourceMeta: obj.SourceMeta,
            Warnings: obj.Warnings,
            OperationArguments: MapOperationArguments(obj.OperationArguments));
    }

    internal static IReadOnlyList<CatalogOperationArgumentDto>? MapOperationArguments(
        IReadOnlyList<DiscoveryOperationArgument>? args) =>
        args is { Count: > 0 }
            ? args.Select(static a => new CatalogOperationArgumentDto(a.Name, a.Location, a.Type, a.Format, a.Required, a.Description)).ToList()
            : null;

    /// <param name="query">Issue #1753: the search text; names the metrics of a semantic model it matched (from the caller's projection only).</param>
    public static CatalogSearchHit ToSearchHit(DiscoveryObject obj, string? effectiveMode, string? language, string? query = null) =>
        Glossary.GlossaryView.ToHit(new(
            TableIdentifier: new TableIdentifier(obj.Domain, obj.Schema, obj.Name),
            DisplayName: obj.DisplayName ?? $"{obj.Domain}.{obj.Name}",
            Description: obj.Description,
            Domain: obj.Domain,
            Sensitivity: obj.Sensitivity,
            CombinedScore: 1.0,
            Bm25Score: 1.0,
            VectorScore: null,
            MatchedTerms: [],
            RelevantColumns: DiscoveryColumnVisibility.VisibleColumns(obj).Select(static c => c.Name).Take(5).ToList(),
            RelatedJoinPaths: [],
            SuggestedGraphQlField: null,
            EffectiveMode: effectiveMode,
            Language: language,
            // The search hit keeps the lowercase index kind token (CatalogEntryKey); it is not a wire value.
            Kind: obj.Kind.ToWireName(),
            DatasetId: CatalogObjectNames.ShortName(obj.Domain, obj.Schema, obj.Name),
            AccessStatus: CatalogAccessStatus.Of(obj.Access),
            MatchedMetrics: Semantic.SemanticMetricSearch.MatchedMetricNames(obj.Semantic?.Metrics, query)), obj.Glossary, query);

    public static IReadOnlyList<CatalogDatasetSummary> FilterProcedureSummaries(
        IReadOnlyList<RegisteredProcedure> visibleProcedures,
        string? domain,
        string? trimmedQuery) =>
        visibleProcedures
            .Where(p => string.IsNullOrWhiteSpace(domain) || string.Equals(p.Definition.CatalogDomain, domain, StringComparison.OrdinalIgnoreCase))
            .Where(p => string.IsNullOrWhiteSpace(trimmedQuery) ||
                        p.Definition.Name.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase) ||
                        p.Definition.Summary.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase) ||
                        (p.Definition.Description?.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase) ?? false) ||
                        p.Definition.Parameters.Any(param => param.Name.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase)))
            .Select(p => new CatalogDatasetSummary(
                DatasetId: $"procedure:{p.Definition.Name}",
                Domain: p.Definition.CatalogDomain,
                Schema: "procedure",
                Table: p.Definition.Name,
                SourceType: "procedure",
                Sensitivity: "NORMAL",
                Description: p.Definition.Summary,
                IsActive: true))
            .ToList();

    public static IReadOnlyList<CatalogSearchHit> FilterProcedureHits(
        IReadOnlyList<RegisteredProcedure> visibleProcedures,
        string? domain,
        string? trimmedQuery) =>
        visibleProcedures
            .Where(p => string.IsNullOrWhiteSpace(domain) || string.Equals(p.Definition.CatalogDomain, domain, StringComparison.OrdinalIgnoreCase))
            .Where(p => string.IsNullOrWhiteSpace(trimmedQuery) ||
                        p.Definition.Name.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase) ||
                        p.Definition.Summary.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase))
            .Select(p => new CatalogSearchHit(
                TableIdentifier: new TableIdentifier(p.Definition.CatalogDomain, "procedure", p.Definition.Name),
                DisplayName: p.Definition.Summary,
                Description: p.Definition.Description ?? p.Definition.Summary,
                Domain: p.Definition.CatalogDomain,
                Sensitivity: "NORMAL",
                CombinedScore: 1.0,
                Bm25Score: 1.0,
                VectorScore: null,
                MatchedTerms: string.IsNullOrWhiteSpace(trimmedQuery) ? [] : [trimmedQuery],
                RelevantColumns: p.Definition.Parameters.Select(param => param.Name).ToList(),
                RelatedJoinPaths: [],
                SuggestedGraphQlField: null,
                Kind: "procedure",
                DatasetId: $"procedure:{p.Definition.Name}",
                AccessStatus: CatalogAccessStatus.Granted))
            .ToList();
}
