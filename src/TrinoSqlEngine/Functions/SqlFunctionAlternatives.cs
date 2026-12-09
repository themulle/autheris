namespace TrinoSqlEngine.Functions;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;

/// <summary>
/// The closest permitted form of a refused function, for the refusal hint. A closed static table keyed by the refused name (as normalized
/// by the refusal) and the target dialect: the text never contains client input, and an entry is offered only when the function or
/// construct it uses is permitted on that dialect, so a hint never suggests something that is refused in turn.
/// </summary>
public static class SqlFunctionAlternatives
{
    private const string Any = "*";

    // An alternative that is plain syntax (CASE): it needs no function permission.
    private const string Construct = "";

    // name -> entries in order; the first entry whose dialect matches and whose required name is permitted wins.
    private static readonly FrozenDictionary<string, Entry[]> Table = Build();

    /// <summary>
    /// The alternative for <paramref name="functionName"/> on <paramref name="dialect"/>, or null. <paramref name="permitted"/> is the
    /// effective allowlist of the statement; <paramref name="timeZoneConversionAvailable"/> says whether <c>convert_timezone</c> runs there.
    /// </summary>
    public static string? For(string? functionName, TargetSqlDialect dialect, IReadOnlySet<string> permitted, bool timeZoneConversionAvailable)
    {
        ArgumentNullException.ThrowIfNull(permitted);
        if (string.IsNullOrEmpty(functionName) || !Table.TryGetValue(functionName, out var entries))
        {
            return null;
        }

        var dialectKey = Key(dialect);
        foreach (var entry in entries)
        {
            if (entry.Dialect != Any && entry.Dialect != dialectKey)
            {
                continue;
            }

            if (entry.Dialect == Any && Array.IndexOf(entry.Except, dialectKey) >= 0)
            {
                continue;
            }

            var available = entry.Requires.Length == 0 || (entry.Requires == "convert_timezone"
                ? timeZoneConversionAvailable && SqlFunctionAllowlists.EffectiveWebSql(dialect, null).Contains("convert_timezone")
                : permitted.Contains(entry.Requires));
            if (available)
            {
                return entry.Text;
            }
        }

        return null;
    }

    private static string Key(TargetSqlDialect dialect) => dialect switch
    {
        TargetSqlDialect.SqlServer => "sqlserver",
        TargetSqlDialect.PostgreSql => "postgresql",
        TargetSqlDialect.Oracle => "oracle",
        TargetSqlDialect.DuckDb => "duckdb",
        TargetSqlDialect.Databricks => "databricks",
        _ => "other",
    };

    private sealed record Entry(string Dialect, string Requires, string Text, string[] Except);

    private static FrozenDictionary<string, Entry[]> Build()
    {
        var map = new Dictionary<string, List<Entry>>(StringComparer.Ordinal);

        void Add(string[] names, string dialect, string requires, string text, params string[] except)
        {
            foreach (var name in names)
            {
                if (!map.TryGetValue(name, out var list))
                {
                    map[name] = list = [];
                }

                list.Add(new Entry(dialect, requires, text, except));
            }
        }

        string[] dateDiff = ["date_diff", "datediff", "timestampdiff", "days_between"];
        Add(dateDiff, "sqlserver", "datediff", "datediff(day, start_date, end_date) (unit first: year, quarter, month, week, day, hour, minute, second)");
        Add(dateDiff, "databricks", "datediff", "datediff(end_date, start_date) (days)");

        string[] dayOfWeek = ["day_of_week", "dow", "dayofweek", "weekday", "isodow", "day_of_week_iso"];
        Add(dayOfWeek, Any, "extract", "EXTRACT(DAY_OF_WEEK FROM x) (ISO: Monday = 1 ... Sunday = 7)", "oracle");

        string[] week = ["week", "week_of_year", "weekofyear", "isoweek", "iso_week"];
        Add(week, Any, "extract", "EXTRACT(WEEK FROM x) (ISO week)");

        string[] dayOfYear = ["day_of_year", "doy", "dayofyear"];
        Add(dayOfYear, Any, "extract", "EXTRACT(DAY_OF_YEAR FROM x)");

        Add(["day_of_month", "dayofmonth"], Any, "extract", "EXTRACT(DAY FROM x)");
        Add(["year_of_week", "yow", "isoyear"], Any, "extract", "EXTRACT(YEAR_OF_WEEK FROM x)", "sqlserver", "oracle");

        string[] zone = ["with_timezone", "at_timezone", "from_utc_timestamp", "to_utc_timestamp", "timezone", "switchoffset", "todatetimeoffset", "from_tz", "convert_tz"];
        Add(zone, Any, "convert_timezone", "convert_timezone('UTC', 'Europe/Berlin', x) (IANA zone names; see the query guide for the two-argument form)");

        string[] format = ["format", "date_format", "to_char", "strftime", "format_datetime"];
        Add(format, "sqlserver", "datename", "datename(month, x), datepart(...) or CAST(x AS varchar) with concat(...)");
        Add(format, Any, "extract", "EXTRACT(YEAR FROM x), date_trunc('month', x) or CAST(x AS varchar) with concat(...)");

        string[] lastDay = ["last_day_of_month", "last_day", "eomonth"];
        Add(lastDay, "sqlserver", "eomonth", "eomonth(x)");
        Add(lastDay, Any, "last_day", "last_day(x)");

        string[] dateAdd = ["dateadd", "date_add", "timestampadd", "add_days"];
        Add(dateAdd, Any, "date_add", "date_add('day', n, x) or x + INTERVAL '1' DAY");

        string[] datePart = ["datepart", "date_part"];
        Add(datePart, Any, "extract", "EXTRACT(<field> FROM x) (YEAR, QUARTER, MONTH, WEEK, DAY, DAY_OF_WEEK, DAY_OF_YEAR, HOUR, MINUTE, SECOND)");

        string[] fromParts = ["datefromparts", "make_date", "date_from_parts"];
        Add(fromParts, "sqlserver", "datefromparts", "datefromparts(year, month, day)");
        Add(fromParts, Any, "make_date", "make_date(year, month, day)");

        Add(["isnull", "ifnull", "nvl"], Any, "coalesce", "coalesce(x, fallback)");
        Add(["iif", "if"], Any, Construct, "CASE WHEN condition THEN a ELSE b END");
        Add(["getdate", "now", "sysdate", "getutcdate", "sysdatetime", "systimestamp"], Any, "current_timestamp", "current_timestamp");
        Add(["len"], Any, "length", "length(x)");
        Add(["charindex", "strpos", "instr", "locate"], Any, "position", "position(needle IN x)");

        var frozen = new Dictionary<string, Entry[]>(StringComparer.Ordinal);
        foreach (var (name, list) in map)
        {
            frozen[name] = [.. list];
        }

        return frozen.ToFrozenDictionary(StringComparer.Ordinal);
    }
}
