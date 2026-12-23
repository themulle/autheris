namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Text.Json;
using Autheris.Modules.Abstractions;

/// <summary>
/// Builds the bounded finding list a rejected semantic manifest import returns. Every message is fixed text per code; names appear only
/// when they passed the validator's name pattern, so no template text, value or exception text reaches the client.
/// </summary>
public static class SemanticManifestFindings
{
    public const int MaxFindings = ModuleProblemFinding.MaxFindings;

    private static readonly FrozenDictionary<string, string> Messages = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["MODEL_COUNT"] = "The manifest declares more semantic models than allowed.",
        ["METRIC_COUNT"] = "The manifest declares more metrics than allowed.",
        ["MANIFEST_SIZE"] = "The manifest is larger than the stored manifest limit.",
        ["MODEL_NAME"] = "The semantic model name is missing or contains characters other than letters, digits, '_' and '-'.",
        ["MODEL_DUPLICATE"] = "The semantic model name is declared more than once.",
        ["METRIC_NAME"] = "The metric name is missing or contains characters other than letters, digits, '_', '.' and '-'.",
        ["METRIC_DUPLICATE"] = "The metric name is declared more than once.",
        ["TEXT_INVALID"] = "A text value is missing, too long or contains control characters.",
        ["GRANULARITY"] = "A time granularity is not one of hour, day, week, month, quarter or year.",
        ["MIN_GROUP_SIZE"] = "min_group_size is out of range.",
        ["PRIVACY_KEY"] = "A meta key names a privacy setting; only min_group_size may be set in the manifest.",
        ["MODEL_REFERENCE"] = "The metric references a semantic model that the manifest does not declare.",
        ["MEASURE_REFERENCE"] = "The metric references a measure that the manifest does not declare.",
        ["METRIC_REFERENCE"] = "The metric references an input metric or measure that the manifest does not declare.",
        ["DIMENSION_REFERENCE"] = "The metric references a dimension that its semantic models do not declare.",
        ["AGGREGATION_UNSUPPORTED"] = "The aggregation is not supported.",
        ["RATIO_INPUTS_MISSING"] = "The ratio metric has no numerator and denominator.",
        ["EXPR_IDENTIFIER"] = "The derived metric expression references an unknown metric or measure.",
        ["CUMULATIVE_INVALID"] = "The cumulative window or grain-to-date setting is invalid.",
        ["CUMULATIVE_NON_ADDITIVE"] = "The cumulative metric aggregates with a function that cannot be accumulated across periods; only sum and count can.",
        ["OFFSET_INVALID"] = "The offset window or offset-to-grain setting of a metric input is invalid.",
        ["TEMPLATE_INVALID"] = "The filter template is not a valid, safe predicate on the model's base table columns.",
        ["BASE_TABLE"] = "The filter's semantic model has no base table visible to the importer.",
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>The fixed message of <paramref name="code"/>.</summary>
    public static string MessageFor(string code) =>
        Messages.TryGetValue(code, out var message) ? message : "The manifest failed this validation check.";

    /// <summary>The findings of <paramref name="invalid"/>, manifest-level first, then per model and per metric; at most <see cref="MaxFindings"/>.</summary>
    public static (ModuleProblemFinding[] Findings, int Total) From(SemanticManifestInvalidException invalid)
    {
        ArgumentNullException.ThrowIfNull(invalid);
        var findings = new List<ModuleProblemFinding>();
        var total = 0;
        var attributed = new HashSet<string>(StringComparer.Ordinal);

        void Add(ModuleProblemFinding finding)
        {
            total++;
            attributed.Add(finding.Code);
            if (findings.Count < MaxFindings)
            {
                findings.Add(finding);
            }
        }

        foreach (var code in invalid.ManifestErrorCodes)
        {
            Add(new ModuleProblemFinding(code, "$", MessageFor(code)));
        }

        foreach (var model in invalid.ModelDiagnostics)
        {
            foreach (var code in model.ErrorCodes)
            {
                Add(new ModuleProblemFinding(code, $"semantic_models[{model.ModelIndex}]", MessageFor(code), Name: model.SafeModelName));
            }
        }

        foreach (var metric in invalid.MetricDiagnostics)
        {
            foreach (var code in metric.ErrorCodes)
            {
                Add(new ModuleProblemFinding(code, $"metrics[{metric.MetricIndex}]", MessageFor(code), Name: metric.SafeMetricName));
            }
        }

        // A code the validator reported without attribution (older callers) still reaches the client once.
        foreach (var code in invalid.ErrorCodes)
        {
            if (!attributed.Contains(code))
            {
                Add(new ModuleProblemFinding(code, "$", MessageFor(code)));
            }
        }

        return ([.. findings], total);
    }

    /// <summary>The single finding of a payload that is not valid JSON: the JSON path and line, never the parser message.</summary>
    public static ModuleProblemFinding FromJson(JsonException invalidJson)
    {
        ArgumentNullException.ThrowIfNull(invalidJson);
        var path = string.IsNullOrEmpty(invalidJson.Path) ? "$" : invalidJson.Path;
        var line = invalidJson.LineNumber is { } l ? $" (line {l + 1})" : string.Empty;
        return new ModuleProblemFinding("JSON_INVALID", path, "The payload is not valid JSON" + line + ".");
    }
}
