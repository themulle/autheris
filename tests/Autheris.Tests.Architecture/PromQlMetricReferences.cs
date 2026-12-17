using System.Text.Json;
using System.Text.RegularExpressions;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Extracts the metric names that PromQL expressions select, and the expressions of the shipped PrometheusRule template and Grafana
/// dashboards. The extraction is deliberately simple: strings, label matchers, range selectors and grouping clauses are removed, and
/// every remaining identifier that is not followed by <c>(</c> (a function or aggregation) and is not a PromQL keyword is a metric name.
/// </summary>
internal static partial class PromQlMetricReferences
{
    private static readonly HashSet<string> Keywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "and", "or", "unless", "bool", "offset", "by", "without", "on", "ignoring", "group_left", "group_right", "inf", "nan",
    };

    public static IReadOnlySet<string> MetricNames(string expression)
    {
        var text = TemplateRegex().Replace(expression, "0");
        text = StringLiteralRegex().Replace(text, "\"\"");
        text = LabelMatcherRegex().Replace(text, " ");
        text = RangeRegex().Replace(text, " ");
        text = GroupingRegex().Replace(text, " ");
        text = OffsetRegex().Replace(text, " ");

        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (Match match in IdentifierRegex().Matches(text))
        {
            var next = match.Index + match.Length;
            while (next < text.Length && char.IsWhiteSpace(text[next]))
            {
                next++;
            }

            if ((next < text.Length && text[next] == '(') || Keywords.Contains(match.Value))
            {
                continue;
            }

            names.Add(match.Value);
        }

        return names;
    }

    /// <summary>The <c>expr</c> values of a PrometheusRule (Helm template) file; block scalars (<c>|</c>, <c>&gt;</c>) are joined.</summary>
    public static IReadOnlyList<string> RuleExpressions(string ruleFileText)
    {
        var lines = ruleFileText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var expressions = new List<string>();
        for (var i = 0; i < lines.Length; i++)
        {
            var match = ExprLineRegex().Match(lines[i]);
            if (!match.Success)
            {
                continue;
            }

            var value = match.Groups["value"].Value.Trim();
            if (value.StartsWith('|') || value.StartsWith('>'))
            {
                var indent = match.Groups["indent"].Value.Length;
                var block = new List<string>();
                while (i + 1 < lines.Length && (lines[i + 1].Trim().Length == 0 || LeadingSpaces(lines[i + 1]) > indent))
                {
                    block.Add(lines[++i].Trim());
                }

                value = string.Join(' ', block);
            }
            else if (value.Length >= 2 && (value[0] == '"' || value[0] == '\'') && value[^1] == value[0])
            {
                value = value[1..^1];
            }

            expressions.Add(value);
        }

        return expressions;
    }

    /// <summary>Every <c>expr</c> string property of a Grafana dashboard JSON document, at any depth.</summary>
    public static IReadOnlyList<string> DashboardExpressions(string dashboardJson)
    {
        using var document = JsonDocument.Parse(dashboardJson);
        var expressions = new List<string>();
        Collect(document.RootElement, expressions);
        return expressions;
    }

    private static void Collect(JsonElement element, List<string> expressions)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    if (property.NameEquals("expr") && property.Value.ValueKind == JsonValueKind.String)
                    {
                        expressions.Add(property.Value.GetString()!);
                    }
                    else
                    {
                        Collect(property.Value, expressions);
                    }
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    Collect(item, expressions);
                }

                break;
        }
    }

    private static int LeadingSpaces(string line) => line.Length - line.TrimStart(' ').Length;

    [GeneratedRegex(@"\{\{.*?\}\}")]
    private static partial Regex TemplateRegex();

    [GeneratedRegex("\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|`[^`]*`")]
    private static partial Regex StringLiteralRegex();

    [GeneratedRegex(@"\{[^{}]*\}")]
    private static partial Regex LabelMatcherRegex();

    [GeneratedRegex(@"\[[^\[\]]*\]")]
    private static partial Regex RangeRegex();

    [GeneratedRegex(@"\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^()]*\)", RegexOptions.IgnoreCase)]
    private static partial Regex GroupingRegex();

    [GeneratedRegex(@"\boffset\s+-?[0-9a-zA-Z]+", RegexOptions.IgnoreCase)]
    private static partial Regex OffsetRegex();

    [GeneratedRegex(@"(?<![\w$.:])[a-zA-Z_:][a-zA-Z0-9_:]*(?![\w])")]
    private static partial Regex IdentifierRegex();

    [GeneratedRegex(@"^(?<indent>\s*)(?:-\s+)?expr:\s*(?<value>.*)$")]
    private static partial Regex ExprLineRegex();
}
