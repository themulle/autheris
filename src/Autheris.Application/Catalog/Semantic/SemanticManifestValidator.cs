namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;

/// <summary>Per-metric validation errors collected during manifest import (fixed codes only; never raw template text).</summary>
public sealed record SemanticManifestMetricDiagnostic(
    int MetricIndex,
    string? SafeMetricName,
    IReadOnlyList<string> ErrorCodes);

/// <summary>Per-model validation errors collected during manifest import (fixed codes only; the name only when it is a valid model name).</summary>
public sealed record SemanticManifestModelDiagnostic(
    int ModelIndex,
    string? SafeModelName,
    IReadOnlyList<string> ErrorCodes);

/// <summary>Outcome of <see cref="SemanticManifestValidator.Validate"/>. Errors are fixed codes: no name, column or template text is ever echoed.</summary>
/// <param name="IsValid">True when the manifest has no error.</param>
/// <param name="Errors">Every distinct error code.</param>
/// <param name="MetricDiagnostics">Codes per metric.</param>
/// <param name="ModelDiagnostics">Codes per semantic model.</param>
/// <param name="ManifestErrors">Codes of the manifest as a whole (counts, size, version, time spines).</param>
public sealed record SemanticManifestValidationResult(
    bool IsValid,
    IReadOnlyList<string> Errors,
    IReadOnlyList<SemanticManifestMetricDiagnostic>? MetricDiagnostics = null,
    IReadOnlyList<SemanticManifestModelDiagnostic>? ModelDiagnostics = null,
    IReadOnlyList<string>? ManifestErrors = null)
{
    public static readonly SemanticManifestValidationResult Valid = new(true, [], []);
}

/// <summary>
/// Validates a parsed semantic manifest before any side effect (#112 SI-112-5, M-2, 08/-14/-16/-17). Pure: no store, no catalog,
/// no table write. Metric filter templates are parsed with the engine's policy parser against the columns of the model's base table;
/// the parse context has no catalog (no subqueries) and no parameters (no <c>:name</c> placeholders, no caller attributes).
/// </summary>
public sealed partial class SemanticManifestValidator
{
    public const int MaxModels = 1_000;
    public const int MaxMetrics = 5_000;
    public const int MaxTextLength = 4_096;
    public const int MaxNameLength = 128;
    public const int MaxMinGroupSize = 1_000_000;
    public const int MaxPersistedJsonBytes = 10 * 1024 * 1024;

    private static readonly HashSet<string> StandardGranularities = new(StringComparer.OrdinalIgnoreCase)
    {
        "hour", "day", "week", "month", "quarter", "year"
    };

    private static readonly HashSet<string> SupportedAggregations = new(StringComparer.OrdinalIgnoreCase)
    {
        "sum", "count", "avg", "average", "min", "max", "count_distinct", "countdistinct"
    };

    private static readonly string[] PrivacyKeyFragments = ["group_size", "strategy", "suppress", "noise", "epsilon", "privacy", "bypass", "consent", "anonym"];
    private static readonly HashSet<string> AllowedPrivacyKeys = new(StringComparer.OrdinalIgnoreCase) { "min_group_size" };

    [GeneratedRegex(@"^[A-Za-z0-9_.\-]{1,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex MetricNamePattern();

    [GeneratedRegex(@"^[A-Za-z0-9_\-]{1,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex ModelNamePattern();

    private readonly IPolicyExpressionParser _parser;
    private readonly SemanticOptions _options;

    public SemanticManifestValidator(IPolicyExpressionParser parser, IOptions<SemanticOptions> options)
    {
        _parser = parser ?? throw new ArgumentNullException(nameof(parser));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>Validator with the production policy parser and default options, for callers without a DI-provided instance.</summary>
    public static SemanticManifestValidator CreateDefault() =>
        new(Autheris.Application.Policy.Lint.PolicyParserSetup.CreateParser(), Options.Create(new SemanticOptions()));

    /// <param name="manifest">The parsed manifest.</param>
    /// <param name="baseTables">Resolved base table per model name; needed only for models whose metrics carry a filter template.</param>
    public SemanticManifestValidationResult Validate(DbtSemanticManifest manifest, IReadOnlyDictionary<string, TableMetadata> baseTables)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(baseTables);

        var errors = new List<string>();
        void Fail(string code)
        {
            if (!errors.Contains(code))
            {
                errors.Add(code);
            }
        }

        var manifestErrors = new List<string>();
        void FailManifest(string code)
        {
            Fail(code);
            if (!manifestErrors.Contains(code))
            {
                manifestErrors.Add(code);
            }
        }

        if (manifest.SemanticModels.Count > MaxModels)
        {
            FailManifest("MODEL_COUNT");
        }

        if (manifest.Metrics.Count > MaxMetrics)
        {
            FailManifest("METRIC_COUNT");
        }

        if (errors.Count > 0)
        {
            return new SemanticManifestValidationResult(false, errors, ManifestErrors: manifestErrors);
        }

        CheckText(manifest.Version, FailManifest, required: false);
        if (manifest.TimeSpines is { Count: > 0 })
        {
            foreach (var spine in manifest.TimeSpines)
            {
                CheckText(spine.NodeRelation, FailManifest, required: true);
                CheckText(spine.ColumnName, FailManifest, required: true);
                if (!StandardGranularities.Contains(spine.TimeGranularity ?? string.Empty))
                {
                    FailManifest("GRANULARITY");
                }
            }
        }

        if (SemanticManifestJson.Serialize(manifest).Length > MaxPersistedJsonBytes)
        {
            FailManifest("MANIFEST_SIZE");
        }

        var modelNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var measureNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var dimensionNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "metric_time" };
        var modelDiagnostics = new List<SemanticManifestModelDiagnostic>();
        for (int modelIdx = 0; modelIdx < manifest.SemanticModels.Count; modelIdx++)
        {
            var model = manifest.SemanticModels[modelIdx];
            var modelErrors = new List<string>();
            void FailModel(string code)
            {
                Fail(code);
                if (!modelErrors.Contains(code))
                {
                    modelErrors.Add(code);
                }
            }

            bool hasValidModelName = model.Name is not null && ModelNamePattern().IsMatch(model.Name);
            if (!hasValidModelName)
            {
                FailModel("MODEL_NAME");
            }
            else if (!modelNames.Add(model.Name!))
            {
                FailModel("MODEL_DUPLICATE");
            }

            CheckText(model.Description, FailModel, required: false);
            CheckText(model.NodeRelation, FailModel, required: false);
            CheckText(model.DefaultAggTimeDimension, FailModel, required: false);
            foreach (var entity in model.Entities)
            {
                CheckText(entity.Name, FailModel, required: true);
                CheckText(entity.Type, FailModel, required: false);
                CheckText(entity.Role, FailModel, required: false);
                CheckText(entity.Expr, FailModel, required: false);
                dimensionNames.Add(entity.Name ?? string.Empty);
            }

            foreach (var measure in model.Measures)
            {
                CheckText(measure.Name, FailModel, required: true);
                CheckText(measure.Aggregation, FailModel, required: false);
                CheckText(measure.Expr, FailModel, required: false);
                CheckText(measure.Description, FailModel, required: false);
                CheckText(measure.Unit, FailModel, required: false);
                CheckMinGroupSize(measure.MinGroupSize, FailModel);
                measureNames.Add(measure.Name ?? string.Empty);
            }

            foreach (var dimension in model.Dimensions)
            {
                CheckText(dimension.Name, FailModel, required: true);
                CheckText(dimension.Type, FailModel, required: false);
                CheckText(dimension.Description, FailModel, required: false);
                CheckText(dimension.Expr, FailModel, required: false);
                CheckText(dimension.TimeGranularity, FailModel, required: false);
                if (!string.IsNullOrWhiteSpace(dimension.TimeGranularity) && !StandardGranularities.Contains(dimension.TimeGranularity.Trim()))
                {
                    FailModel("GRANULARITY");
                }
                CheckGranularities(dimension.AllowedTimeGranularities, FailModel);
                dimensionNames.Add(dimension.Name ?? string.Empty);
            }

            if (model.Meta is not null)
            {
                foreach (var (key, value) in model.Meta)
                {
                    CheckText(key, FailModel, required: true);
                    CheckText(value, FailModel, required: false);
                    if (!AllowedPrivacyKeys.Contains(key) && PrivacyKeyFragments.Any(f => key.Contains(f, StringComparison.OrdinalIgnoreCase)))
                    {
                        FailModel("PRIVACY_KEY");
                    }
                }
            }

            if (modelErrors.Count > 0)
            {
                modelDiagnostics.Add(new SemanticManifestModelDiagnostic(modelIdx, hasValidModelName ? model.Name : null, modelErrors));
            }
        }

        // Pre-index all valid metric names so forward references (ratio/derived metrics declared before inputs) resolve cleanly.
        var allMetricLookup = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase);
        foreach (var metric in manifest.Metrics)
        {
            if (metric.Name is not null && MetricNamePattern().IsMatch(metric.Name))
            {
                allMetricLookup.TryAdd(metric.Name, metric);
            }
        }

        var metricNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var metricDiagnostics = new List<SemanticManifestMetricDiagnostic>();

        for (int metricIdx = 0; metricIdx < manifest.Metrics.Count; metricIdx++)
        {
            var metric = manifest.Metrics[metricIdx];
            var metricErrors = new List<string>();
            void FailMetric(string code)
            {
                Fail(code);
                if (!metricErrors.Contains(code))
                {
                    metricErrors.Add(code);
                }
            }

            bool hasValidName = metric.Name is not null && MetricNamePattern().IsMatch(metric.Name);
            if (!hasValidName)
            {
                FailMetric("METRIC_NAME");
            }
            else if (!metricNames.Add(metric.Name!))
            {
                FailMetric("METRIC_DUPLICATE");
            }

            CheckText(metric.Type, FailMetric, required: false);
            CheckText(metric.Description, FailMetric, required: false);
            CheckText(metric.Label, FailMetric, required: false);
            CheckText(metric.TypeParams, FailMetric, required: false);
            CheckText(metric.Unit, FailMetric, required: false);
            CheckText(metric.Format, FailMetric, required: false);
            CheckMinGroupSize(metric.MinGroupSize, FailMetric);
            CheckGranularities(metric.AllowedTimeGranularities, FailMetric);
            CheckCumulative(manifest, metric, FailMetric);

            if (metric.AggregationParams is { } aggParams)
            {
                CheckText(aggParams.SemanticModel, FailMetric, required: true);
                if (!string.IsNullOrWhiteSpace(aggParams.SemanticModel) && !modelNames.Contains(aggParams.SemanticModel))
                {
                    FailMetric("MODEL_REFERENCE");
                }

                CheckText(aggParams.Aggregation, FailMetric, required: true);
                if (!string.IsNullOrWhiteSpace(aggParams.Aggregation) && !SupportedAggregations.Contains(aggParams.Aggregation.Trim()))
                {
                    FailMetric("AGGREGATION_UNSUPPORTED");
                }

                CheckText(aggParams.Expr, FailMetric, required: false);
                CheckText(aggParams.AggTimeDimension, FailMetric, required: false);
                CheckText(aggParams.NonAdditiveDimension, FailMetric, required: false);
            }

            foreach (var measure in metric.Measures)
            {
                CheckText(measure, FailMetric, required: true);
                if (!measureNames.Contains(measure))
                {
                    FailMetric("MEASURE_REFERENCE");
                }
            }

            if (metric.Numerator is not null)
            {
                ValidateMetricInput(manifest, metric.Numerator, allMetricLookup, measureNames, baseTables, FailMetric);
            }

            if (metric.Denominator is not null)
            {
                ValidateMetricInput(manifest, metric.Denominator, allMetricLookup, measureNames, baseTables, FailMetric);
            }

            if (string.Equals(metric.Type, "ratio", StringComparison.OrdinalIgnoreCase) &&
                metric.Numerator is null && metric.Denominator is null &&
                metric.Measures.Count < 2 && string.IsNullOrWhiteSpace(metric.TypeParams))
            {
                FailMetric("RATIO_INPUTS_MISSING");
            }

            var derivedAllowedIds = new HashSet<string>(allMetricLookup.Keys, StringComparer.OrdinalIgnoreCase);
            derivedAllowedIds.UnionWith(measureNames);

            if (metric.InputMetrics is { Count: > 0 })
            {
                foreach (var input in metric.InputMetrics)
                {
                    ValidateMetricInput(manifest, input, allMetricLookup, measureNames, baseTables, FailMetric);
                    derivedAllowedIds.Add(input.EffectiveAlias);
                }
            }

            if (string.Equals(metric.Type, "derived", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(metric.TypeParams))
            {
                try
                {
                    var exprAst = SemanticMetricExpressionParser.Parse(metric.TypeParams);
                    foreach (var ident in SemanticMetricExpressionParser.CollectIdentifiers(exprAst))
                    {
                        if (!derivedAllowedIds.Contains(ident))
                        {
                            FailMetric("EXPR_IDENTIFIER");
                        }
                    }
                }
                catch (SemanticMetricExpressionException ex)
                {
                    FailMetric(ex.ErrorCode);
                }
            }

            foreach (var dimension in metric.Dimensions)
            {
                CheckText(dimension, FailMetric, required: true);
                var leaf = dimension.Contains("__", StringComparison.Ordinal) ? dimension[(dimension.LastIndexOf("__", StringComparison.Ordinal) + 2)..] : dimension;
                if (!dimensionNames.Contains(dimension) && !dimensionNames.Contains(leaf))
                {
                    FailMetric("DIMENSION_REFERENCE");
                }
            }

            foreach (var (key, value) in metric.Meta)
            {
                CheckText(key, FailMetric, required: true);
                CheckText(value, FailMetric, required: false);
                if (!AllowedPrivacyKeys.Contains(key) && PrivacyKeyFragments.Any(f => key.Contains(f, StringComparison.OrdinalIgnoreCase)))
                {
                    FailMetric("PRIVACY_KEY");
                }
            }

            if (!string.IsNullOrWhiteSpace(metric.Filter))
            {
                CheckFilterTemplate(manifest, metric, metric.Filter!, allMetricLookup, baseTables, FailMetric);
            }

            if (metricErrors.Count > 0)
            {
                metricDiagnostics.Add(new SemanticManifestMetricDiagnostic(
                    metricIdx,
                    hasValidName ? metric.Name : null,
                    metricErrors));
            }
        }

        return errors.Count == 0
            ? SemanticManifestValidationResult.Valid
            : new SemanticManifestValidationResult(false, errors, metricDiagnostics, modelDiagnostics, manifestErrors);
    }

    private static void CheckText(string? value, Action<string> fail, bool required)
    {
        if (value is null)
        {
            if (required)
            {
                fail("TEXT_INVALID");
            }

            return;
        }

        if (value.Length > MaxTextLength || (required && value.Length == 0))
        {
            fail("TEXT_INVALID");
            return;
        }

        foreach (var ch in value)
        {
            if (char.IsControl(ch) && ch is not ('\n' or '\r' or '\t'))
            {
                fail("TEXT_INVALID");
                return;
            }
        }
    }

    private static void CheckMinGroupSize(int? value, Action<string> fail)
    {
        if (value is < 1 or > MaxMinGroupSize)
        {
            fail("MIN_GROUP_SIZE");
        }
    }

    private static void CheckGranularities(IReadOnlyList<string>? granularities, Action<string> fail)
    {
        if (granularities is null)
        {
            return;
        }

        foreach (var g in granularities)
        {
            if (!StandardGranularities.Contains(g ?? string.Empty))
            {
                fail("GRANULARITY");
            }
        }
    }

    private static void CheckCumulativeParams(DbtMetric metric, Action<string> fail)
    {
        bool hasWindow = !string.IsNullOrWhiteSpace(metric.CumulativeWindow);
        bool hasGrainToDate = !string.IsNullOrWhiteSpace(metric.CumulativeGrainToDate);
        if (hasWindow && hasGrainToDate)
        {
            fail("CUMULATIVE_INVALID");
            return;
        }

        if (hasWindow && !SemanticTimeGrainHelper.TryParseWindowSpec(metric.CumulativeWindow, out _, out _))
        {
            fail("CUMULATIVE_INVALID");
        }

        if (hasGrainToDate && !StandardGranularities.Contains(metric.CumulativeGrainToDate!.Trim()))
        {
            fail("CUMULATIVE_INVALID");
        }
    }

    private static void CheckCumulative(DbtSemanticManifest manifest, DbtMetric metric, Action<string> fail)
    {
        CheckCumulativeParams(metric, fail);
        CheckCumulativeAdditive(manifest, metric, fail);
    }

    private static void CheckCumulativeAdditive(DbtSemanticManifest manifest, DbtMetric metric, Action<string> fail)
    {
        if (!string.Equals(metric.Type, "cumulative", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var measures = manifest.SemanticModels
            .SelectMany(static m => m.Measures)
            .Where(m => metric.Measures.Contains(m.Name, StringComparer.OrdinalIgnoreCase));
        if (SemanticCumulativeRules.FindNonAdditiveAggregation(metric, measures) is not null)
        {
            fail("CUMULATIVE_NON_ADDITIVE");
        }
    }

    private void ValidateMetricInput(
        DbtSemanticManifest manifest,
        DbtMetricInput input,
        IReadOnlyDictionary<string, DbtMetric> allMetricLookup,
        HashSet<string> measureNames,
        IReadOnlyDictionary<string, TableMetadata> baseTables,
        Action<string> fail)
    {
        CheckText(input.Name, fail, required: true);
        CheckText(input.Alias, fail, required: false);

        if (!string.IsNullOrWhiteSpace(input.OffsetWindow) && !string.IsNullOrWhiteSpace(input.OffsetToGrain))
        {
            fail("OFFSET_INVALID");
        }
        else if (!string.IsNullOrWhiteSpace(input.OffsetWindow) &&
                 !SemanticTimeGrainHelper.TryParseWindowSpec(input.OffsetWindow, out _, out _))
        {
            fail("OFFSET_INVALID");
        }
        else if (!string.IsNullOrWhiteSpace(input.OffsetToGrain) &&
                 !StandardGranularities.Contains(input.OffsetToGrain.Trim()))
        {
            fail("OFFSET_INVALID");
        }

        DbtMetric? targetMetric = null;
        bool isMetric = !string.IsNullOrWhiteSpace(input.Name) && allMetricLookup.TryGetValue(input.Name, out targetMetric);
        bool isMeasure = !string.IsNullOrWhiteSpace(input.Name) && measureNames.Contains(input.Name);
        if (!isMetric && !isMeasure)
        {
            fail("METRIC_REFERENCE");
            return;
        }

        if (!string.IsNullOrWhiteSpace(input.Filter))
        {
            if (isMetric)
            {
                CheckFilterTemplate(manifest, targetMetric!, input.Filter!, allMetricLookup, baseTables, fail);
            }
            else
            {
                var measureOwner = manifest.SemanticModels.FirstOrDefault(m =>
                    m.Measures.Any(ms => string.Equals(ms.Name, input.Name, StringComparison.OrdinalIgnoreCase)));
                if (measureOwner is null)
                {
                    fail("BASE_TABLE");
                }
                else
                {
                    CheckFilterTemplateOnModel(manifest, measureOwner, input.Filter!, baseTables, fail);
                }
            }
        }
    }

    private void CheckFilterTemplate(
        DbtSemanticManifest manifest,
        DbtMetric metric,
        string raw,
        IReadOnlyDictionary<string, DbtMetric> allMetricLookup,
        IReadOnlyDictionary<string, TableMetadata> baseTables,
        Action<string> fail)
    {
        var model = TryResolveAnchorModel(metric, manifest.SemanticModels, allMetricLookup, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        if (model is null)
        {
            fail("BASE_TABLE");
            return;
        }

        CheckFilterTemplateOnModel(manifest, model, raw, baseTables, fail);
    }

    private void CheckFilterTemplateOnModel(
        DbtSemanticManifest manifest,
        DbtSemanticModel model,
        string raw,
        IReadOnlyDictionary<string, TableMetadata> baseTables,
        Action<string> fail)
    {
        if (raw.Length > _options.MaxFilterTemplateLength)
        {
            fail("TEMPLATE_INVALID");
            return;
        }

        var cleanedResult = SemanticDbtFilterTemplate.CleanAndResolve(raw, model, manifest.SemanticModels);
        if (cleanedResult.HasUnreachableReference)
        {
            fail("DIMENSION_REFERENCE");
            return;
        }

        if (!IsSafeTemplateText(cleanedResult.CleanedSql))
        {
            fail("TEMPLATE_INVALID");
            return;
        }

        if (!baseTables.TryGetValue(model.Name, out var table))
        {
            fail("BASE_TABLE");
            return;
        }

        List<TableMetadata>? additionalTables = null;
        if (cleanedResult.ReferencedModels.Count > 0)
        {
            additionalTables = new List<TableMetadata>(cleanedResult.ReferencedModels.Count);
            foreach (var refModel in cleanedResult.ReferencedModels)
            {
                if (!baseTables.TryGetValue(refModel.Name, out var refTable))
                {
                    fail("BASE_TABLE");
                    return;
                }

                additionalTables.Add(refTable);
            }
        }

        try
        {
            TemplateParser.Parse(_parser, cleanedResult.CleanedSql, table, additionalTables);
        }
        catch (Exception ex) when (ex is PolicyParseException or ArgumentException or InvalidOperationException)
        {
            fail("TEMPLATE_INVALID");
        }
    }

    private static DbtSemanticModel? TryResolveAnchorModel(
        DbtMetric metric,
        IReadOnlyList<DbtSemanticModel> models,
        IReadOnlyDictionary<string, DbtMetric> allMetricLookup,
        HashSet<string> visited)
    {
        if (!visited.Add(metric.Name))
        {
            return null;
        }

        if (metric.AggregationParams is { } ap)
        {
            return models.FirstOrDefault(m => string.Equals(m.Name, ap.SemanticModel, StringComparison.OrdinalIgnoreCase));
        }

        if (metric.Numerator is not null && allMetricLookup.TryGetValue(metric.Numerator.Name, out var numMetric))
        {
            var resolved = TryResolveAnchorModel(numMetric, models, allMetricLookup, visited);
            if (resolved is not null)
            {
                return resolved;
            }
        }

        if (metric.InputMetrics is { Count: > 0 })
        {
            foreach (var input in metric.InputMetrics)
            {
                if (allMetricLookup.TryGetValue(input.Name, out var sub))
                {
                    var resolved = TryResolveAnchorModel(sub, models, allMetricLookup, visited);
                    if (resolved is not null)
                    {
                        return resolved;
                    }
                }
            }
        }

        try
        {
            return SemanticMetricQueryService.ResolveModelAndMeasures(metric, models).Model;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>Structural pre-scan: no statement separator, NUL, control character, comment token or unbalanced quote.</summary>
    internal static bool IsSafeTemplateText(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Contains("--", StringComparison.Ordinal) || text.Contains("/*", StringComparison.Ordinal) ||
            text.Contains("*/", StringComparison.Ordinal))
        {
            return false;
        }

        var single = false;
        var dbl = false;
        foreach (var ch in text)
        {
            if (ch == '\0' || (char.IsControl(ch) && ch is not (' ' or '\t' or '\r' or '\n')))
            {
                return false;
            }

            if (ch == '\'' && !dbl)
            {
                single = !single;
            }
            else if (ch == '"' && !single)
            {
                dbl = !dbl;
            }
            else if (ch == ';' && !single && !dbl)
            {
                return false;
            }
        }

        return !single && !dbl && !text.Contains(';', StringComparison.Ordinal);
    }

    /// <summary>
    /// The one parse of a metric filter template: policy parser, base-table columns, the row-policy function list, no parameters, no catalog.
    /// Used at import (here) and again at query time so a manifest stored before a schema change still fails closed (16 d).
    /// </summary>
    internal static class TemplateParser
    {
        public static PolicyPredicate Parse(
            IPolicyExpressionParser parser,
            string cleanedTemplate,
            TableMetadata table,
            IEnumerable<TableMetadata>? additionalTables = null)
        {
            var target = PolicyParameterNamer.ToTargetDialect(table.Dialect);
            var columns = new List<string>(table.Columns.Select(c => c.ColumnName));
            if (additionalTables is not null)
            {
                var seen = new HashSet<string>(columns, StringComparer.OrdinalIgnoreCase);
                foreach (var extra in additionalTables)
                {
                    foreach (var col in extra.Columns)
                    {
                        if (seen.Add(col.ColumnName))
                        {
                            columns.Add(col.ColumnName);
                        }
                    }
                }
            }

            var context = new PolicyParseContext(
                new TableIdentity(table.Table.SchemaName, table.Table.TableName),
                columns,
                SqlFunctionAllowlists.BuildForPolicy(target, null),
                new Dictionary<string, PolicyValue>(),
                CatalogVersion: 0)
            {
                Catalog = null,
                TargetDialect = target
            };
            return parser.Parse(cleanedTemplate, context);
        }
    }
}
