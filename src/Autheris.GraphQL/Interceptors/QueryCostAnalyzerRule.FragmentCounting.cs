namespace Autheris.GraphQL.Interceptors;

using System;
using System.Collections.Generic;
using System.Linq;
using HotChocolate;
using HotChocolate.Language;
using HotChocolate.Types;

public sealed partial class QueryCostAnalyzerRule
{
    internal const int MaxSpreadExpansions = 250;

    /// <summary>Selections visited on this thread by the cost walkers. Test-only work meter; never read by production decisions.</summary>
    [ThreadStatic]
    private static long t_selectionVisits;

    private long _validationSelectionVisits;

    internal static long CurrentThreadSelectionVisits => t_selectionVisits;

    /// <summary>Cumulative selections visited by <see cref="Validate"/> on this instance. Test-only work meter.</summary>
    internal long ValidationSelectionVisits => Interlocked.Read(ref _validationSelectionVisits);

    private readonly record struct FragmentWalkSummary(int FieldCount, int ExpandedSpreads);

    private readonly record struct FragmentWalkResult(
        int FieldCount,
        int ExpandedSpreads,
        bool HitActiveCycle,
        bool LimitExceeded);

    /// <summary>
    /// M-13: Returns the largest count of root fields (including aliases, resolved across inline fragments and
    /// fragment spreads) over all operations in the document. Stops once <paramref name="stopAfter"/> or
    /// <see cref="MaxSpreadExpansions"/> is exceeded.
    /// </summary>
    public static int CountMaxRootFields(DocumentNode document, int stopAfter = int.MaxValue) =>
        CountMaxRootFields(document, stopAfter, out bool spreadLimitExceeded) is var count && spreadLimitExceeded
            ? OverflowCount(stopAfter)
            : count;

    internal static int CountMaxRootFields(DocumentNode document, int stopAfter, out bool spreadLimitExceeded)
    {
        var fragments = BuildFragmentLookup(document);
        return CountRootSelectionFields(
            document.Definitions.OfType<OperationDefinitionNode>(),
            fragments,
            static field => !field.Name.Value.StartsWith("__", StringComparison.Ordinal),
            stopAfter,
            out spreadLimitExceeded);
    }

    /// <summary>
    /// #112 the largest number of typed aggregate and <c>queryMetrics</c> root fields (aliases counted separately,
    /// fragments resolved) over the operations of the document. Stops once <paramref name="stopAfter"/> or
    /// <see cref="MaxSpreadExpansions"/> is exceeded.
    /// </summary>
    public static int CountAggregateRootFields(DocumentNode document, ISchemaDefinition schema, int stopAfter = int.MaxValue) =>
        CountAggregateRootFields(document, schema, stopAfter, out bool spreadLimitExceeded) is var count && spreadLimitExceeded
            ? OverflowCount(stopAfter)
            : count;

    internal static int CountAggregateRootFields(
        DocumentNode document,
        ISchemaDefinition schema,
        int stopAfter,
        out bool spreadLimitExceeded)
    {
        var fragments = BuildFragmentLookup(document);
        var rootType = schema.QueryType;
        return CountRootSelectionFields(
            document.Definitions.OfType<OperationDefinitionNode>().Where(static o => o.Operation == OperationType.Query),
            fragments,
            field => rootType.Fields.TryGetField(field.Name.Value, out var def) && IsTypedAggregateField(field.Name.Value, def),
            stopAfter,
            out spreadLimitExceeded);
    }

    private static Dictionary<string, FragmentDefinitionNode> BuildFragmentLookup(DocumentNode document)
    {
        var fragments = new Dictionary<string, FragmentDefinitionNode>(StringComparer.Ordinal);
        foreach (var fragment in document.Definitions.OfType<FragmentDefinitionNode>())
        {
            fragments.TryAdd(fragment.Name.Value, fragment);
        }

        return fragments;
    }

    private static int CountRootSelectionFields(
        IEnumerable<OperationDefinitionNode> operations,
        IReadOnlyDictionary<string, FragmentDefinitionNode> fragments,
        Func<FieldNode, bool> isCountedField,
        int stopAfter,
        out bool spreadLimitExceeded)
    {
        var memo = new Dictionary<string, FragmentWalkSummary>(StringComparer.Ordinal);
        var activeFragments = new HashSet<string>(StringComparer.Ordinal);
        int astSpreadVisits = 0;
        int max = 0;
        spreadLimitExceeded = false;

        foreach (var operation in operations)
        {
            var result = WalkSelectionSet(
                operation.SelectionSet,
                fragments,
                isCountedField,
                activeFragments,
                memo,
                ref astSpreadVisits,
                stopAfter);

            if (result.LimitExceeded)
            {
                spreadLimitExceeded = true;
                return OverflowCount(stopAfter);
            }

            max = Math.Max(max, result.FieldCount);
            if (max > stopAfter)
            {
                break;
            }
        }

        return max;
    }

    private static FragmentWalkResult WalkSelectionSet(
        SelectionSetNode selectionSet,
        IReadOnlyDictionary<string, FragmentDefinitionNode> fragments,
        Func<FieldNode, bool> isCountedField,
        HashSet<string> activeFragments,
        Dictionary<string, FragmentWalkSummary> memo,
        ref int astSpreadVisits,
        int stopAfter)
    {
        int fieldCount = 0;
        int expandedSpreads = 0;
        bool hitActiveCycle = false;

        foreach (var selection in selectionSet.Selections)
        {
            t_selectionVisits++;
            if (fieldCount > stopAfter)
            {
                return new FragmentWalkResult(fieldCount, expandedSpreads, hitActiveCycle, LimitExceeded: false);
            }

            switch (selection)
            {
                case FieldNode field:
                    if (isCountedField(field))
                    {
                        fieldCount = SafeAdd(fieldCount, 1);
                    }

                    break;

                case InlineFragmentNode inline:
                    var inlineResult = WalkSelectionSet(
                        inline.SelectionSet,
                        fragments,
                        isCountedField,
                        activeFragments,
                        memo,
                        ref astSpreadVisits,
                        stopAfter);
                    fieldCount = SafeAdd(fieldCount, inlineResult.FieldCount);
                    expandedSpreads = AddSaturatedSpreads(expandedSpreads, inlineResult.ExpandedSpreads);
                    hitActiveCycle |= inlineResult.HitActiveCycle;
                    if (inlineResult.LimitExceeded || expandedSpreads > MaxSpreadExpansions)
                    {
                        return new FragmentWalkResult(fieldCount, MaxSpreadExpansions + 1, hitActiveCycle, LimitExceeded: true);
                    }

                    break;

                case FragmentSpreadNode spread:
                    if (!fragments.TryGetValue(spread.Name.Value, out var fragDef))
                    {
                        expandedSpreads = AddSaturatedSpreads(expandedSpreads, 1);
                        if (expandedSpreads > MaxSpreadExpansions)
                        {
                            return new FragmentWalkResult(fieldCount, MaxSpreadExpansions + 1, hitActiveCycle, LimitExceeded: true);
                        }

                        break;
                    }

                    if (memo.TryGetValue(fragDef.Name.Value, out var cached))
                    {
                        fieldCount = SafeAdd(fieldCount, cached.FieldCount);
                        expandedSpreads = AddSaturatedSpreads(expandedSpreads, 1 + cached.ExpandedSpreads);
                        if (expandedSpreads > MaxSpreadExpansions)
                        {
                            return new FragmentWalkResult(fieldCount, MaxSpreadExpansions + 1, hitActiveCycle, LimitExceeded: true);
                        }

                        break;
                    }

                    if (!activeFragments.Add(fragDef.Name.Value))
                    {
                        hitActiveCycle = true;
                        expandedSpreads = AddSaturatedSpreads(expandedSpreads, 1);
                        if (expandedSpreads > MaxSpreadExpansions)
                        {
                            return new FragmentWalkResult(fieldCount, MaxSpreadExpansions + 1, hitActiveCycle, LimitExceeded: true);
                        }

                        break;
                    }

                    try
                    {
                        if (++astSpreadVisits > MaxSpreadExpansions)
                        {
                            return new FragmentWalkResult(fieldCount, MaxSpreadExpansions + 1, hitActiveCycle, LimitExceeded: true);
                        }

                        var fragResult = WalkSelectionSet(
                            fragDef.SelectionSet,
                            fragments,
                            isCountedField,
                            activeFragments,
                            memo,
                            ref astSpreadVisits,
                            stopAfter);

                        if (fragResult.LimitExceeded)
                        {
                            return new FragmentWalkResult(fieldCount, MaxSpreadExpansions + 1, hitActiveCycle | fragResult.HitActiveCycle, LimitExceeded: true);
                        }

                        if (!fragResult.HitActiveCycle)
                        {
                            memo[fragDef.Name.Value] = new FragmentWalkSummary(fragResult.FieldCount, fragResult.ExpandedSpreads);
                        }

                        fieldCount = SafeAdd(fieldCount, fragResult.FieldCount);
                        expandedSpreads = AddSaturatedSpreads(expandedSpreads, 1 + fragResult.ExpandedSpreads);
                        hitActiveCycle |= fragResult.HitActiveCycle;
                        if (expandedSpreads > MaxSpreadExpansions)
                        {
                            return new FragmentWalkResult(fieldCount, MaxSpreadExpansions + 1, hitActiveCycle, LimitExceeded: true);
                        }
                    }
                    finally
                    {
                        activeFragments.Remove(fragDef.Name.Value);
                    }

                    break;
            }
        }

        return new FragmentWalkResult(fieldCount, expandedSpreads, hitActiveCycle, LimitExceeded: false);
    }

    private static int AddSaturatedSpreads(int current, int added) =>
        (int)Math.Min((long)MaxSpreadExpansions + 1L, (long)current + added);

    private static int OverflowCount(int stopAfter) =>
        stopAfter == int.MaxValue ? int.MaxValue : stopAfter + 1;
}
