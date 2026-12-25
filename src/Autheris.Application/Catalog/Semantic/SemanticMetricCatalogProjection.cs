namespace Autheris.Application.Catalog.Semantic;

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Security;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// The descriptive fields of a metric that every authenticated caller may see (#112 A1-6 c). Filter templates, type parameters
/// and free-form <c>Meta</c> are manifest implementation detail and are never part of it.
/// </summary>
public sealed record MetricDefinitionSummary(string Name, string Type, string? Label, string? Description, string? Unit)
{
    /// <summary>Explicit allow-list mapper: no reflection, no copy-all.</summary>
    public static MetricDefinitionSummary From(DbtMetric metric)
    {
        System.ArgumentNullException.ThrowIfNull(metric);
        // Label and description are manifest text: cleaned of invisible and bidirectional characters and bounded like all other catalog text.
        return new MetricDefinitionSummary(
            metric.Name,
            metric.Type,
            Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.SanitizeText(metric.Label, Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.MaxDisplayNameRunes),
            Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.SanitizeText(metric.Description, Autheris.Application.Catalog.Discovery.DiscoveryTextSanitizer.MaxDescriptionRunes),
            metric.Unit);
    }
}

/// <summary>
/// Shapes the semantic metric catalog per caller for REST, MCP and GraphQL. Only administrators of the manifest see the full definition
/// (and only on the list and describe routes); every other authenticated caller gets <see cref="MetricDefinitionSummary"/>.
/// </summary>
public static class SemanticMetricCatalogProjection
{
    public static bool SeesDefinitionDetails(ClaimsPrincipal? user) => ControlPlanePrivileges.MaySeeMetricDefinitions(user);

    public static IReadOnlyList<object> Project(IReadOnlyList<DbtMetric> metrics, ClaimsPrincipal? user)
    {
        if (SeesDefinitionDetails(user))
        {
            return metrics.Cast<object>().ToList();
        }

        return metrics.Select(m => (object)MetricDefinitionSummary.From(m)).ToList();
    }

    /// <summary>One metric for the describe route: the full definition for administrators, the summary otherwise.</summary>
    public static object ProjectOne(DbtMetric metric, ClaimsPrincipal? user) =>
        SeesDefinitionDetails(user) ? metric : MetricDefinitionSummary.From(metric);
}
