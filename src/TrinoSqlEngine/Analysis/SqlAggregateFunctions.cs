namespace TrinoSqlEngine.Analysis;

using System;
using System.Collections.Frozen;

/// <summary>Lower-case names of aggregate functions shared by the mask guards and the query analyzer.</summary>
internal static class SqlAggregateFunctions
{
    public static readonly FrozenSet<string> Names = new[]
    {
        "count", "count_big", "sum", "avg", "min", "max", "every", "any_value", "median", "mode",
        "stddev", "stddev_pop", "stddev_samp", "variance", "var_pop", "var_samp", "var", "stdev", "stdevp", "varp",
        "corr", "covar_pop", "covar_samp", "regr_slope", "regr_intercept", "regr_r2",
        "bool_and", "bool_or", "bit_and", "bit_or", "bit_xor", "count_if", "max_by", "min_by", "arbitrary",
        "array_agg", "string_agg", "listagg", "group_concat", "json_agg", "jsonb_agg", "json_arrayagg", "json_objectagg",
        "xmlagg", "collect_list", "collect_set", "approx_distinct", "approx_count_distinct", "approx_percentile",
        "percentile_cont", "percentile_disc", "percentile_approx", "first_value_agg", "checksum", "histogram", "map_agg", "multimap_agg"
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
}
