namespace Autheris.GraphQL.Interceptors;

using System;
using System.Collections.Generic;
using Autheris.Application.Analytics;
using Autheris.GraphQL.Catalog;
using HotChocolate;
using HotChocolate.Language;
using HotChocolate.Types;

public sealed partial class QueryCostAnalyzerRule
{
    /// <summary>A generated <c>T_groups</c> root field: name suffix and a <c>T_group_row</c> result type.</summary>
    private static bool IsFlatGroupsField(string fieldName, IOutputFieldDefinition definition) =>
        fieldName.EndsWith(AggregateTypeNames.GroupsFieldSuffix, StringComparison.Ordinal) &&
        UnwrapType(definition.Type) is INameProvider { Name: var typeName } &&
        typeName.EndsWith(AggregateTypeNames.GroupRowSuffix, StringComparison.Ordinal);

    /// <summary>
    /// Prices a flat aggregation root field from its row selection like the nested shape: distinct group columns, distinct aggregate
    /// fields (<c>*_count_distinct</c> with the count-distinct weight). Fragments are resolved with memoization and a spread budget,
    /// duplicates count once, and <c>@skip/@include</c> are ignored so the price is an upper bound. Without the table the worst case
    /// applies. Returns false when the distinct response keys under the row exceed twice the group and aggregate limits (output alias
    /// amplification) or when fragment spreads exceed <see cref="MaxSpreadExpansions"/>.
    /// </summary>
    private bool TryFlatAggregateCost(
        FieldNode field,
        IReadOnlyDictionary<string, FragmentDefinitionNode>? fragments,
        CatalogTableType? table,
        SelectionMeter? meter,
        out double cost,
        out IValueNode? groupByValue)
    {
        var responseKeys = new HashSet<string>(StringComparer.Ordinal);
        var columns = new Dictionary<string, string>(StringComparer.Ordinal);
        var aggregates = new Dictionary<string, bool>(StringComparer.Ordinal);
        int maxResponseKeys = 2 * (_maxGroupByColumns + _maxAggregates);
        bool withinBudget = true;

        if (field.SelectionSet is not null)
        {
            var activeFragments = new HashSet<string>(StringComparer.Ordinal);
            var visitedFragments = new HashSet<string>(StringComparer.Ordinal);
            var spreadMemo = new Dictionary<string, int>(StringComparer.Ordinal);
            int astSpreadVisits = 0;

            withinBudget = CollectFlatRowFields(
                field.SelectionSet,
                fragments,
                activeFragments,
                visitedFragments,
                spreadMemo,
                ref astSpreadVisits,
                meter,
                maxResponseKeys,
                responseKeys,
                table,
                columns,
                aggregates,
                out _,
                out _);
        }

        cost = 0;
        groupByValue = null;
        if (!withinBudget || responseKeys.Count > maxResponseKeys)
        {
            return false;
        }

        if (table is null)
        {
            cost = (_maxGroupByColumns * AggregationCostCalculator.GroupByColumnWeight)
                   + (_maxAggregates * AggregationCostCalculator.CountDistinctWeight);
            return true;
        }

        cost += columns.Count * AggregationCostCalculator.GroupByColumnWeight;
        foreach (var distinct in aggregates.Values)
        {
            cost += distinct ? AggregationCostCalculator.CountDistinctWeight : AggregationCostCalculator.AggregateSelectionWeight;
        }

        var items = new List<IValueNode>(columns.Count);
        foreach (var columnField in columns.Values)
        {
            items.Add(new EnumValueNode(columnField));
        }

        groupByValue = new ListValueNode(items);
        return true;
    }

    private static bool CollectFlatRowFields(
        SelectionSetNode selectionSet,
        IReadOnlyDictionary<string, FragmentDefinitionNode>? fragments,
        HashSet<string> activeFragments,
        HashSet<string> visitedFragments,
        Dictionary<string, int> spreadMemo,
        ref int astSpreadVisits,
        SelectionMeter? meter,
        int maxResponseKeys,
        HashSet<string> responseKeys,
        CatalogTableType? table,
        Dictionary<string, string> columns,
        Dictionary<string, bool> aggregates,
        out int expandedSpreads,
        out bool hitActiveCycle)
    {
        expandedSpreads = 0;
        hitActiveCycle = false;

        foreach (var selection in selectionSet.Selections)
        {
            meter?.Visit();
            switch (selection)
            {
                case FieldNode row:
                    responseKeys.Add(row.Alias?.Value ?? row.Name.Value);
                    if (responseKeys.Count > maxResponseKeys)
                    {
                        return false;
                    }

                    if (table is not null && FlatAggregateRowFields.Find(table, row.Name.Value) is { } rowField)
                    {
                        switch (rowField.Role)
                        {
                            case FlatAggregateRowFieldRole.Column:
                                columns[row.Name.Value] = rowField.Column!.FieldName;
                                break;
                            case FlatAggregateRowFieldRole.Count or FlatAggregateRowFieldRole.Aggregate:
                                aggregates[row.Name.Value] = rowField.Function == AggregateFunction.CountDistinct;
                                break;
                        }
                    }

                    break;

                case InlineFragmentNode inline:
                    if (!CollectFlatRowFields(
                        inline.SelectionSet,
                        fragments,
                        activeFragments,
                        visitedFragments,
                        spreadMemo,
                        ref astSpreadVisits,
                        meter,
                        maxResponseKeys,
                        responseKeys,
                        table,
                        columns,
                        aggregates,
                        out int inlineSpreads,
                        out bool inlineCycle))
                    {
                        return false;
                    }

                    hitActiveCycle |= inlineCycle;
                    expandedSpreads = AddSaturatedSpreads(expandedSpreads, inlineSpreads);
                    if (expandedSpreads > MaxSpreadExpansions)
                    {
                        return false;
                    }

                    break;

                case FragmentSpreadNode spread:
                    if (fragments is null || !fragments.TryGetValue(spread.Name.Value, out var fragment))
                    {
                        expandedSpreads = AddSaturatedSpreads(expandedSpreads, 1);
                        if (expandedSpreads > MaxSpreadExpansions)
                        {
                            return false;
                        }

                        break;
                    }

                    if (spreadMemo.TryGetValue(fragment.Name.Value, out int cachedChildSpreads) &&
                        visitedFragments.Contains(fragment.Name.Value))
                    {
                        expandedSpreads = AddSaturatedSpreads(expandedSpreads, 1 + cachedChildSpreads);
                        if (expandedSpreads > MaxSpreadExpansions)
                        {
                            return false;
                        }

                        break;
                    }

                    if (!activeFragments.Add(fragment.Name.Value))
                    {
                        hitActiveCycle = true;
                        expandedSpreads = AddSaturatedSpreads(expandedSpreads, 1);
                        if (expandedSpreads > MaxSpreadExpansions)
                        {
                            return false;
                        }

                        break;
                    }

                    try
                    {
                        if (++astSpreadVisits > MaxSpreadExpansions)
                        {
                            return false;
                        }

                        if (!CollectFlatRowFields(
                            fragment.SelectionSet,
                            fragments,
                            activeFragments,
                            visitedFragments,
                            spreadMemo,
                            ref astSpreadVisits,
                            meter,
                            maxResponseKeys,
                            responseKeys,
                            table,
                            columns,
                            aggregates,
                            out int childSpreads,
                            out bool childCycle))
                        {
                            return false;
                        }

                        if (!childCycle)
                        {
                            visitedFragments.Add(fragment.Name.Value);
                            spreadMemo[fragment.Name.Value] = childSpreads;
                        }

                        hitActiveCycle |= childCycle;
                        expandedSpreads = AddSaturatedSpreads(expandedSpreads, 1 + childSpreads);
                        if (expandedSpreads > MaxSpreadExpansions)
                        {
                            return false;
                        }
                    }
                    finally
                    {
                        activeFragments.Remove(fragment.Name.Value);
                    }

                    break;
            }
        }

        return true;
    }
}
