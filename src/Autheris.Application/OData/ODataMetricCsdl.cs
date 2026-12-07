namespace Autheris.Application.OData;

using System.Collections.Generic;
using System.Text;

/// <summary>CSDL and service document fragments of the semantic metric entity sets.</summary>
public static class ODataMetricCsdl
{
    /// <summary>
    /// One EntityType per metric set. The key is every dimension property (one group per dimension combination); a metric without
    /// dimensions has one entity keyed by its value property. The value property is the only measure and is nullable.
    /// </summary>
    public static void AppendEntityTypes(StringBuilder sb, IReadOnlyList<ODataMetricEntitySet>? metricSets)
    {
        if (metricSets is null)
        {
            return;
        }

        foreach (var set in metricSets)
        {
            var typeName = ODataCsdlGenerator.EscapeAttribute(set.EntitySetName);
            sb.AppendLine($"      <EntityType Name=\"{typeName}\">");
            sb.AppendLine("        <Key>");
            if (set.Dimensions.Count == 0)
            {
                sb.AppendLine($"          <PropertyRef Name=\"{ODataCsdlGenerator.EscapeAttribute(set.MetricName)}\" />");
            }
            else
            {
                foreach (var dimension in set.Dimensions)
                {
                    sb.AppendLine($"          <PropertyRef Name=\"{ODataCsdlGenerator.EscapeAttribute(dimension.Name)}\" />");
                }
            }

            sb.AppendLine("        </Key>");
            if (!string.IsNullOrWhiteSpace(set.Description))
            {
                sb.AppendLine($"        <Annotation Term=\"Core.Description\" String=\"{ODataCsdlGenerator.EscapeAttribute(set.Description)}\" />");
            }

            foreach (var dimension in set.Dimensions)
            {
                AppendProperty(sb, dimension.Name, dimension.EdmType, nullable: false, dimension.Description);
            }

            AppendProperty(sb, set.MetricName, set.ValueEdmType, nullable: set.Dimensions.Count > 0, description: null);
            sb.AppendLine("      </EntityType>");
        }
    }

    public static void AppendEntitySets(StringBuilder sb, string escapedNamespace, IReadOnlyList<ODataMetricEntitySet>? metricSets)
    {
        if (metricSets is null)
        {
            return;
        }

        foreach (var set in metricSets)
        {
            var name = ODataCsdlGenerator.EscapeAttribute(set.EntitySetName);
            sb.AppendLine($"        <EntitySet Name=\"{name}\" EntityType=\"{escapedNamespace}.{name}\" />");
        }
    }

    /// <summary>Service document entries; the URL is the flat entity set name.</summary>
    public static void AppendServiceDocumentEntries(List<object> entitySets, IReadOnlyList<ODataMetricEntitySet>? metricSets)
    {
        if (metricSets is null)
        {
            return;
        }

        foreach (var set in metricSets)
        {
            entitySets.Add(new Dictionary<string, object?>
            {
                ["name"] = set.EntitySetName,
                ["kind"] = "EntitySet",
                ["url"] = set.EntitySetName
            });
        }
    }

    private static void AppendProperty(StringBuilder sb, string name, string edmType, bool nullable, string? description)
    {
        var nullStr = nullable ? string.Empty : " Nullable=\"false\"";
        var escapedName = ODataCsdlGenerator.EscapeAttribute(name);
        var scale = edmType == "Edm.Decimal" ? " Scale=\"variable\"" : string.Empty;
        if (string.IsNullOrWhiteSpace(description))
        {
            sb.AppendLine($"        <Property Name=\"{escapedName}\" Type=\"{edmType}\"{scale}{nullStr} />");
            return;
        }

        sb.AppendLine($"        <Property Name=\"{escapedName}\" Type=\"{edmType}\"{scale}{nullStr}>");
        sb.AppendLine($"          <Annotation Term=\"Core.Description\" String=\"{ODataCsdlGenerator.EscapeAttribute(description)}\" />");
        sb.AppendLine("        </Property>");
    }
}
