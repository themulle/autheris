namespace Autheris.Application.Sql.View;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;

public static partial class WebSqlViewComposer
{
    private static WebSqlViewPlan ComposeGroupedPlan(
        IReadOnlyList<OutputColumn> outputs,
        ParsedView parsed,
        ViewTarget target,
        string source,
        string? where,
        Dictionary<string, object?> parameters)
    {
        // Issue #1293: validate aggregate aliases against output columns (no collision).
        var outputNames = new HashSet<string>(outputs.Select(static o => o.Name), StringComparer.OrdinalIgnoreCase);
        var aggregateAliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var agg in parsed.Aggregates)
        {
            if (outputNames.Contains(agg.Alias))
            {
                throw WebSqlViewException.ForColumn("An aggregate alias must not collide with an output column of the statement:", agg.Alias);
            }

            aggregateAliases[agg.Alias] = agg.Alias;
        }

        var groupBySet = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var groupByCols = new StringBuilder();
        var projections = new StringBuilder();
        foreach (var groupCol in parsed.GroupBy)
        {
            var rendered = target.Column(groupCol);
            groupBySet[groupCol] = rendered;
            if (groupByCols.Length > 0)
            {
                groupByCols.Append(", ");
            }

            groupByCols.Append(rendered);

            if (projections.Length > 0)
            {
                projections.Append(", ");
            }

            projections.Append(rendered);
        }

        foreach (var agg in parsed.Aggregates)
        {
            if (projections.Length > 0)
            {
                projections.Append(", ");
            }

            if (agg.Column is null)
            {
                projections.Append("COUNT(*) AS ").Append(agg.Alias);
            }
            else
            {
                projections.Append(agg.Function).Append('(').Append(target.Column(agg.Column)).Append(") AS ").Append(agg.Alias);
            }
        }

        var groupedOrderBy = new StringBuilder();
        foreach (var order in parsed.OrderBy)
        {
            string orderExpr;
            if (groupBySet.TryGetValue(order.Column, out var groupedColExpr))
            {
                orderExpr = groupedColExpr;
            }
            else if (aggregateAliases.TryGetValue(order.Column, out var aggAlias))
            {
                orderExpr = aggAlias;
            }
            else
            {
                throw WebSqlViewException.ForColumn("When groupBy or aggregates is used, view.orderBy may only name a groupBy column or an aggregate alias:", order.Column);
            }

            if (groupedOrderBy.Length > 0)
            {
                groupedOrderBy.Append(", ");
            }

            groupedOrderBy.Append(orderExpr).Append(order.Descending ? " DESC" : " ASC");
        }

        var groupedSelect = new StringBuilder("SELECT ").Append(projections).Append(' ').Append(source);
        if (where is not null)
        {
            groupedSelect.Append(" WHERE ").Append(where);
        }

        if (groupByCols.Length > 0)
        {
            groupedSelect.Append(" GROUP BY ").Append(groupByCols);
        }

        if (groupedOrderBy.Length > 0)
        {
            groupedSelect.Append(" ORDER BY ").Append(groupedOrderBy);
        }

        string? groupedCountSql = null;
        if (parsed.TotalCount)
        {
            if (groupByCols.Length == 0)
            {
                throw new WebSqlViewException("view.totalCount cannot be combined with aggregates without groupBy.");
            }

            var innerGroups = new StringBuilder("SELECT ").Append(groupByCols).Append(' ').Append(source);
            if (where is not null)
            {
                innerGroups.Append(" WHERE ").Append(where);
            }

            innerGroups.Append(" GROUP BY ").Append(groupByCols);
            groupedCountSql = $"SELECT COUNT(*) AS {TotalCountColumn} FROM (\n{innerGroups}\n) AS {GroupCountAlias}";
        }

        return new WebSqlViewPlan(groupedSelect.ToString(), groupedCountSql, parameters, groupedOrderBy.Length > 0);
    }

    private static List<string> ParseGroupBy(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            throw new WebSqlViewException("view.groupBy must be a non-empty array of column names.");
        }

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in element.EnumerateArray())
        {
            if (result.Count >= MaxGroupByColumns)
            {
                throw new WebSqlViewException($"view.groupBy has more than {MaxGroupByColumns} entries.");
            }

            if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString()))
            {
                throw new WebSqlViewException("Each view.groupBy entry must be a non-empty column name.");
            }

            var column = item.GetString()!;
            if (!seen.Add(column))
            {
                throw new WebSqlViewException("A column may appear only once in view.groupBy.");
            }

            result.Add(column);
        }

        if (result.Count == 0)
        {
            throw new WebSqlViewException("view.groupBy must be a non-empty array of column names.");
        }

        return result;
    }

    private static List<ViewAggregate> ParseAggregates(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            throw new WebSqlViewException("view.aggregates must be a non-empty array.");
        }

        var result = new List<ViewAggregate>();
        var seenAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in element.EnumerateArray())
        {
            if (result.Count >= MaxAggregates)
            {
                throw new WebSqlViewException($"view.aggregates has more than {MaxAggregates} entries.");
            }

            if (item.ValueKind != JsonValueKind.Object)
            {
                throw new WebSqlViewException("Each view.aggregates entry must be an object.");
            }

            string? fn = null;
            string? column = null;
            bool hasColumn = false;
            string? alias = null;
            foreach (var member in item.EnumerateObject())
            {
                switch (member.Name)
                {
                    case "fn" when member.Value.ValueKind == JsonValueKind.String:
                        fn = member.Value.GetString()?.ToLowerInvariant() switch
                        {
                            "sum" => "SUM",
                            "avg" => "AVG",
                            "min" => "MIN",
                            "max" => "MAX",
                            "count" => "COUNT",
                            _ => throw new WebSqlViewException("view.aggregates fn must be one of: sum, avg, min, max, count.")
                        };
                        break;
                    case "column" when member.Value.ValueKind == JsonValueKind.String:
                        hasColumn = true;
                        column = member.Value.GetString();
                        break;
                    case "column" when member.Value.ValueKind == JsonValueKind.Null:
                        hasColumn = true;
                        column = null;
                        break;
                    case "as" when member.Value.ValueKind == JsonValueKind.String:
                        alias = member.Value.GetString();
                        break;
                    default:
                        throw new WebSqlViewException("A view.aggregates entry has a member that is not supported. Supported: fn, column, as.");
                }
            }

            if (fn is null)
            {
                throw new WebSqlViewException("Each view.aggregates entry needs fn (sum, avg, min, max, count).");
            }

            if (fn != "COUNT")
            {
                if (string.IsNullOrWhiteSpace(column))
                {
                    throw new WebSqlViewException($"Aggregate '{fn.ToLowerInvariant()}' requires a column.");
                }
            }
            else if (hasColumn && column is not null && string.IsNullOrWhiteSpace(column))
            {
                throw new WebSqlViewException("Aggregate 'count' column must be a non-empty column name or omitted.");
            }

            if (string.IsNullOrEmpty(alias) || alias.Length > MaxAliasLength || !IsPlainIdentifier(alias)
                || alias.StartsWith("__gql_", StringComparison.OrdinalIgnoreCase)
                || alias.StartsWith("__param_", StringComparison.OrdinalIgnoreCase))
            {
                throw new WebSqlViewException("Each view.aggregates entry needs a valid 'as' identifier alias.");
            }

            if (!seenAliases.Add(alias))
            {
                throw new WebSqlViewException("Each aggregate 'as' alias must be unique.");
            }

            result.Add(new ViewAggregate(fn, column, alias));
        }

        if (result.Count == 0)
        {
            throw new WebSqlViewException("view.aggregates must be a non-empty array.");
        }

        return result;
    }
}
