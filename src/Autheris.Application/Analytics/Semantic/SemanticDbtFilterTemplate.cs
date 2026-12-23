namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Domain.Model;

/// <summary>
/// Reference extracted from a dbt filter template (<c>{{ Dimension('entity__dim') }}</c>,
/// <c>{{ TimeDimension('entity__dim', 'grain') }}</c>, or <c>{{ Entity('entity') }}</c>).
/// </summary>
public sealed record DbtTemplateDimensionRef(
    string Kind,
    string? EntityPrefix,
    string Name,
    string? Grain)
{
    public string RawQualifiedName => string.IsNullOrWhiteSpace(EntityPrefix) ? Name : $"{EntityPrefix}__{Name}";
}

/// <summary>
/// Result of cleaning and resolving a dbt filter template against semantic models.
/// </summary>
public sealed record CleanedDbtFilterResult(
    string CleanedSql,
    IReadOnlyList<DbtTemplateDimensionRef> TemplateRefs,
    IReadOnlyList<DbtSemanticModel> ReferencedModels,
    bool HasUnreachableReference);

/// <summary>
/// Parses, cleans, and resolves dbt Semantic Layer filter templates (<c>Dimension(...)</c>,
/// <c>TimeDimension(..., 'grain')</c>, <c>Entity(...)</c>), preserving cross-model entity prefixes
/// and translating logical dimension/entity names to their physical <c>expr</c> column expressions.
/// </summary>
public static partial class SemanticDbtFilterTemplate
{
    [GeneratedRegex(
        @"(?:\{\{\s*)?(Dimension|TimeDimension|Entity)\(\s*['""](?:([A-Za-z0-9_]+)__)?([A-Za-z0-9_]+)['""](?:\s*,\s*['""]([A-Za-z0-9_]+)['""])?\s*\)(?:\s*\}\})?",
        RegexOptions.CultureInvariant)]
    private static partial Regex DbtRefPattern();

    /// <summary>
    /// Cleans a dbt filter template to plain SQL without model metadata (resolving template macros to their leaf names).
    /// </summary>
    public static string CleanSimple(string rawFilter)
    {
        var text = StripOuterBraces(rawFilter);
        text = DbtRefPattern().Replace(text, "$3");
        return text.Replace("{{", string.Empty, StringComparison.Ordinal)
                   .Replace("}}", string.Empty, StringComparison.Ordinal)
                   .Trim();
    }

    /// <summary>
    /// Extracts all <c>Dimension</c>/<c>TimeDimension</c>/<c>Entity</c> template references from a raw filter string.
    /// </summary>
    public static IReadOnlyList<DbtTemplateDimensionRef> ExtractReferences(string rawFilter)
    {
        if (string.IsNullOrWhiteSpace(rawFilter))
        {
            return [];
        }

        var refs = new List<DbtTemplateDimensionRef>();
        foreach (Match m in DbtRefPattern().Matches(rawFilter))
        {
            var kind = m.Groups[1].Value;
            var prefix = m.Groups[2].Success && !string.IsNullOrWhiteSpace(m.Groups[2].Value) ? m.Groups[2].Value : null;
            var name = m.Groups[3].Value;
            var grain = m.Groups[4].Success && !string.IsNullOrWhiteSpace(m.Groups[4].Value) ? m.Groups[4].Value : null;
            refs.Add(new DbtTemplateDimensionRef(kind, prefix, name, grain));
        }

        return refs;
    }

    /// <summary>
    /// Cleans a dbt filter template using the manifest's semantic models, resolving each template macro
    /// to the owning model's physical <c>expr</c> and verifying entity reachability from <paramref name="anchorModel"/>.
    /// </summary>
    public static CleanedDbtFilterResult CleanAndResolve(
        string rawFilter,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allModels,
        bool preserveEntityPrefixForCrossModel = false)
    {
        ArgumentNullException.ThrowIfNull(rawFilter);
        ArgumentNullException.ThrowIfNull(anchorModel);
        ArgumentNullException.ThrowIfNull(allModels);

        var text = StripOuterBraces(rawFilter);
        var refs = new List<DbtTemplateDimensionRef>();
        var referencedModels = new List<DbtSemanticModel>();
        var seenModels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool hasUnreachable = false;

        var replaced = DbtRefPattern().Replace(text, match =>
        {
            var kind = match.Groups[1].Value;
            var prefix = match.Groups[2].Success && !string.IsNullOrWhiteSpace(match.Groups[2].Value) ? match.Groups[2].Value : null;
            var name = match.Groups[3].Value;
            var grain = match.Groups[4].Success && !string.IsNullOrWhiteSpace(match.Groups[4].Value) ? match.Groups[4].Value : null;
            var dimRef = new DbtTemplateDimensionRef(kind, prefix, name, grain);
            refs.Add(dimRef);

            if (grain is not null && IsTimeDimension(kind) && !TimeGrains.Contains(grain))
            {
                hasUnreachable = true;
            }

            var owner = ResolveReferenceOwner(dimRef, anchorModel, allModels);
            if (owner is null)
            {
                // Special case: metric_time resolves to anchor's primary time dimension if present.
                if (string.Equals(name, "metric_time", StringComparison.OrdinalIgnoreCase))
                {
                    var timeDim = anchorModel.Dimensions.FirstOrDefault(d => string.Equals(d.Type, "time", StringComparison.OrdinalIgnoreCase));
                    return timeDim is not null ? TruncateToGrain(FormatExprForPredicate(timeDim.ColumnExpr), kind, grain, timeDim) : name;
                }

                // If prefix was explicitly given and no model matched, mark unreachable.
                if (!string.IsNullOrWhiteSpace(prefix))
                {
                    hasUnreachable = true;
                }

                return name;
            }

            if (!string.Equals(owner.Name, anchorModel.Name, StringComparison.OrdinalIgnoreCase))
            {
                if (!SemanticEntityJoinPlanner.CanReachModelWithoutFanOut(anchorModel, owner, allModels))
                {
                    hasUnreachable = true;
                }
                else if (seenModels.Add(owner.Name))
                {
                    referencedModels.Add(owner);
                }
            }

            if (preserveEntityPrefixForCrossModel && !string.Equals(owner.Name, anchorModel.Name, StringComparison.OrdinalIgnoreCase))
            {
                // Keep qualified form entity__dim so downstream join SQL qualifier binds to the exact target model!
                return TruncateToGrain(!string.IsNullOrWhiteSpace(prefix) ? $"{prefix}__{name}" : name, kind, grain, FindDimension(owner, name));
            }

            var physExpr = ResolvePhysicalColumnExpr(owner, kind, name);
            return TruncateToGrain(FormatExprForPredicate(physExpr), kind, grain, FindDimension(owner, name));
        });

        replaced = replaced.Replace("{{", string.Empty, StringComparison.Ordinal)
                           .Replace("}}", string.Empty, StringComparison.Ordinal)
                           .Trim();

        return new CleanedDbtFilterResult(replaced, refs, referencedModels, hasUnreachable);
    }

    public static DbtSemanticModel? ResolveReferenceOwner(
        DbtTemplateDimensionRef dimRef,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        bool isEntity = string.Equals(dimRef.Kind, "Entity", StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(dimRef.EntityPrefix))
        {
            // 1. Check if anchorModel itself owns this entity prefix AND has the dimension/entity.
            if (ModelHasEntityKey(anchorModel, dimRef.EntityPrefix!) && ModelHasTarget(anchorModel, dimRef.Name, isEntity))
            {
                return anchorModel;
            }

            // 2. Find a model whose primary/unique entity matches EntityPrefix and declares the dimension/entity.
            var byPrimary = allModels.FirstOrDefault(m =>
                m.Entities.Any(e => IsPrimaryOrUnique(e) && MatchesEntityKey(e, dimRef.EntityPrefix!)) &&
                ModelHasTarget(m, dimRef.Name, isEntity));
            if (byPrimary is not null)
            {
                return byPrimary;
            }

            // 3. Fallback: any model with matching entity key and target dimension/entity.
            var byAny = allModels.FirstOrDefault(m =>
                ModelHasEntityKey(m, dimRef.EntityPrefix!) &&
                ModelHasTarget(m, dimRef.Name, isEntity));
            if (byAny is not null)
            {
                return byAny;
            }

            // 4. If no model declares an entity matching EntityPrefix, allow falling back to anchorModel when it owns the dimension.
            bool prefixMatchesAnyEntity = allModels.Any(m => ModelHasEntityKey(m, dimRef.EntityPrefix!));
            if (!prefixMatchesAnyEntity && ModelHasTarget(anchorModel, dimRef.Name, isEntity))
            {
                return anchorModel;
            }

            return null;
        }

        if (ModelHasTarget(anchorModel, dimRef.Name, isEntity))
        {
            return anchorModel;
        }

        return allModels.FirstOrDefault(m =>
            ModelHasTarget(m, dimRef.Name, isEntity) &&
            SemanticEntityJoinPlanner.CanReachModelWithoutFanOut(anchorModel, m, allModels));
    }

    public static string ResolvePhysicalColumnExpr(DbtSemanticModel model, string kind, string name)
    {
        if (string.Equals(kind, "Entity", StringComparison.OrdinalIgnoreCase))
        {
            var ent = model.Entities.FirstOrDefault(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));
            return ent?.ColumnExpr ?? name;
        }

        var dim = model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase));
        if (dim is not null)
        {
            return dim.ColumnExpr;
        }

        var fallbackEnt = model.Entities.FirstOrDefault(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));
        return fallbackEnt?.ColumnExpr ?? name;
    }

    private static readonly HashSet<string> TimeGrains = new(StringComparer.OrdinalIgnoreCase)
    {
        "second", "minute", "hour", "day", "week", "month", "quarter", "year"
    };

    private static bool IsTimeDimension(string kind) => string.Equals(kind, "TimeDimension", StringComparison.OrdinalIgnoreCase);

    private static DbtDimension? FindDimension(DbtSemanticModel model, string name) =>
        model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// A time dimension reference with a grain compares the value truncated to that grain, as dbt renders it. A dimension that is already
    /// kept at that grain is compared as it is.
    /// </summary>
    private static string TruncateToGrain(string expr, string kind, string? grain, DbtDimension? dimension) =>
        grain is not null && IsTimeDimension(kind) && TimeGrains.Contains(grain)
        && !string.Equals(dimension?.TimeGranularity, grain, StringComparison.OrdinalIgnoreCase)
            ? $"date_trunc('{grain.ToLowerInvariant()}', {expr})"
            : expr;

    private static string FormatExprForPredicate(string expr)
    {
        var trimmed = expr.Trim();
        return SemanticSqlColumnQualifier.IsPlainIdentifier(trimmed) ? trimmed : $"({trimmed})";
    }

    private static string StripOuterBraces(string rawFilter)
    {
        var text = rawFilter.Trim();
        if (text.StartsWith("{{", StringComparison.Ordinal) && text.EndsWith("}}", StringComparison.Ordinal))
        {
            // Only strip outer braces if there isn't an earlier closing "}}" inside (e.g. "{{ Dimension('a') }} = {{ Dimension('b') }}").
            int firstClose = text.IndexOf("}}", 2, StringComparison.Ordinal);
            if (firstClose == text.Length - 2)
            {
                text = text[2..^2].Trim();
            }
        }

        return text;
    }

    private static bool ModelHasTarget(DbtSemanticModel model, string name, bool entityOnly)
    {
        if (model.Entities.Any(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return !entityOnly && model.Dimensions.Any(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    private static bool ModelHasEntityKey(DbtSemanticModel model, string key) =>
        model.Entities.Any(e => MatchesEntityKey(e, key));

    private static bool MatchesEntityKey(DbtEntity entity, string key) =>
        string.Equals(entity.Name, key, StringComparison.OrdinalIgnoreCase) ||
        (!string.IsNullOrWhiteSpace(entity.Role) && string.Equals(entity.Role, key, StringComparison.OrdinalIgnoreCase));

    private static bool IsPrimaryOrUnique(DbtEntity entity) =>
        string.Equals(entity.Type, "primary", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(entity.Type, "unique", StringComparison.OrdinalIgnoreCase);
}
