using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #1852: every metric that a shipped alert rule or Grafana dashboard selects must be a series the gateway exports on
/// <c>/metrics</c>. The exported set is derived from the instruments in code and the production scrape filter (see
/// <see cref="ExportedMetricCatalog"/>), so a renamed instrument, a meter dropped from the filter or a typo in a rule fails here.
/// The instrument naming convention is enforced on the same set.
/// </summary>
public sealed partial class MonitoringMetricReferenceTests
{
    private const string PrometheusRulePath = "deploy/helm/autheris/templates/prometheusrule.yaml";
    private const string DashboardDirectory = "deploy/containers/monitoring/dashboards";

    /// <summary>
    /// Instruments that implement an OpenTelemetry semantic convention keep the convention's name instead of the <c>autheris</c> prefix.
    /// </summary>
    private static readonly string[] SemanticConventionPrefixes = ["db.client.", "gen_ai.client.", "gen_ai.guardrail."];

    [Fact]
    public async Task Alert_rules_reference_only_exported_metrics()
    {
        var expressions = PromQlMetricReferences.RuleExpressions(RepositoryScan.ReadText(PrometheusRulePath));
        expressions.ShouldNotBeEmpty($"{PrometheusRulePath} has no alert expressions; the check would pass vacuously.");

        var catalog = await ExportedMetricCatalog.GetAsync();
        UnknownReferences(expressions, catalog.SeriesNames).ShouldBeEmpty(
            $"{PrometheusRulePath} selects metrics that /metrics never exports. Use the exported series names (see docs/operations-runbook.md, Monitoring).");
    }

    [Fact]
    public async Task Dashboards_reference_only_exported_metrics()
    {
        var dashboards = RepositoryScan.EnumerateFiles(DashboardDirectory, "*.json");
        dashboards.ShouldNotBeEmpty();

        var catalog = await ExportedMetricCatalog.GetAsync();
        var unknown = new List<string>();
        foreach (var dashboard in dashboards)
        {
            var expressions = PromQlMetricReferences.DashboardExpressions(RepositoryScan.ReadText(dashboard));
            expressions.ShouldNotBeEmpty($"{dashboard} has no panel queries; the check would pass vacuously.");
            unknown.AddRange(UnknownReferences(expressions, catalog.SeriesNames).Select(u => $"{dashboard}: {u}"));
        }

        unknown.ShouldBeEmpty("Dashboard queries select metrics that /metrics never exports.");
    }

    [Fact]
    public async Task Scrape_exports_http_request_metrics_and_cluster_state_gauge()
    {
        var catalog = await ExportedMetricCatalog.GetAsync();

        catalog.SeriesNames.ShouldContain("microsoft_aspnetcore_hosting_http_server_request_duration_count");
        catalog.SeriesNames.ShouldContain("microsoft_aspnetcore_hosting_http_server_request_duration_bucket");
        catalog.SeriesNames.ShouldContain("microsoft_aspnetcore_hosting_http_server_active_requests");
        catalog.SeriesNames.ShouldContain("autheris_core_autheris_cluster_state_connected");
        catalog.SeriesNames.ShouldContain("system_runtime_dotnet_process_memory_working_set");
    }

    [Fact]
    public async Task Instrument_names_follow_the_naming_convention()
    {
        var catalog = await ExportedMetricCatalog.GetAsync();
        var autheris = catalog.Instruments.Where(i => i.MeterName.StartsWith("Autheris.", StringComparison.Ordinal)).ToList();
        autheris.Count.ShouldBeGreaterThan(50, "the instrument discovery found too few Autheris instruments; it would pass vacuously.");

        var violations = autheris
            .Where(i => !AutherisInstrumentNameRegex().IsMatch(i.Name)
                        && !SemanticConventionPrefixes.Any(p => i.Name.StartsWith(p, StringComparison.Ordinal)))
            .Select(i => $"{i.MeterName}: {i.Name}")
            .ToList();

        violations.ShouldBeEmpty(
            "Instrument names start with 'autheris' followed by lowercase segments separated by '.' or '_' (or keep an OpenTelemetry " +
            "semantic convention name). See docs/operations-runbook.md, Monitoring.");
    }

    [Fact]
    public async Task Instruments_map_to_distinct_prometheus_series()
    {
        var catalog = await ExportedMetricCatalog.GetAsync();

        // prometheus-net names a series <meter>_<instrument>, lowercased with every other character replaced by '_'.
        var collisions = catalog.Instruments
            .GroupBy(i => NonWordRegex().Replace($"{i.MeterName}_{i.Name}".ToLowerInvariant(), "_"), StringComparer.Ordinal)
            .Where(g => g.Count() > 1)
            .Select(g => $"{g.Key}: {string.Join(", ", g.Select(i => $"{i.MeterName}/{i.Name}{(i.IsHistogram ? " (histogram)" : string.Empty)}"))}")
            .ToList();

        collisions.ShouldBeEmpty("Two instruments render to the same Prometheus series name.");
    }

    [Theory]
    [InlineData("sum(rate(foo_total{status=~\"5..\"}[2m])) / sum(rate(foo_total[2m])) * 100 > 0.5", "foo_total")]
    [InlineData("histogram_quantile(0.99, sum(rate(bar_seconds_bucket{job=\"x\"}[$__rate_interval])) by (le)) > 0.25", "bar_seconds_bucket")]
    [InlineData("increase(a_total[5m]) > 0 and on (pod) b_gauge == 0", "a_total,b_gauge")]
    [InlineData("sum without (instance) (rate(c_total[1m] offset 5m)) * 1e3", "c_total")]
    [InlineData("{{ .Values.threshold }} < d_gauge", "d_gauge")]
    public void PromQl_extraction_returns_only_metric_selectors(string expression, string expected)
    {
        PromQlMetricReferences.MetricNames(expression).Order(StringComparer.Ordinal)
            .ShouldBe(expected.Split(',').Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Rule_expressions_are_read_from_plain_and_block_scalars()
    {
        const string rules = """
            {{- if .Values.monitoring.prometheusRule.enabled }}
                    - alert: One
                      expr: up_total == 0
                    - alert: Two
                      expr: |
                        sum(rate(x_total[1m]))
                          > 1
                      for: 1m
                    - alert: Three
                      expr: "y_gauge < 1"
            {{- end }}
            """;

        PromQlMetricReferences.RuleExpressions(rules).ShouldBe(["up_total == 0", "sum(rate(x_total[1m])) > 1", "y_gauge < 1"]);
    }

    [Fact]
    public void Unknown_metric_reference_is_reported()
    {
        var exported = new HashSet<string>(StringComparer.Ordinal) { "known_total" };

        UnknownReferences(["rate(known_total[1m]) + rate(http_requests_total[1m])"], exported)
            .ShouldBe(["http_requests_total (in: rate(known_total[1m]) + rate(http_requests_total[1m]))"]);
    }

    private static List<string> UnknownReferences(IEnumerable<string> expressions, IReadOnlySet<string> exported) =>
        expressions
            .SelectMany(e => PromQlMetricReferences.MetricNames(e).Where(n => !exported.Contains(n)).Select(n => $"{n} (in: {e})"))
            .Distinct(StringComparer.Ordinal)
            .ToList();

    [GeneratedRegex(@"^autheris[._][a-z0-9]+(?:[._][a-z0-9]+)*$")]
    private static partial Regex AutherisInstrumentNameRegex();

    [GeneratedRegex(@"[^a-z0-9_]")]
    private static partial Regex NonWordRegex();
}
