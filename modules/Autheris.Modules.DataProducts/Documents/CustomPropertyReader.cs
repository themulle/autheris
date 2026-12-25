namespace Autheris.Modules.DataProducts.Documents;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.Json;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Common.Yaml;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>Where a <c>customProperties</c> list sits. The level decides which Autheris controls are meaningful there.</summary>
internal enum CustomPropertyLevel
{
    /// <summary>Any place without Autheris controls: ports, servers, quality rules, team members and so on.</summary>
    Other,

    /// <summary>The top of a data contract.</summary>
    Contract,

    /// <summary>A schema object (table) of a data contract.</summary>
    Object,

    /// <summary>A property (column) of a schema object.</summary>
    Property,

    /// <summary>The top of a data product.</summary>
    Product,
}

/// <summary>
/// Reads <c>customProperties</c> against the allowlist. Every <c>autheris_</c> key is defined here with a type and a level; a key that is not
/// defined, is used at the wrong level or carries a value of the wrong shape rejects the document, so a misspelled control cannot pass
/// unnoticed. Keys of other organisations are accepted only when the operator listed the key or its prefix.
/// </summary>
internal static class CustomPropertyReader
{
    public const string Prefix = "autheris_";
    public const int MaxInformationalValueLength = 8 * 1024;
    public const int MaxReasonLength = 1000;

    private static readonly Dictionary<string, CustomPropertyLevel[]> Controls = new(StringComparer.Ordinal)
    {
        ["autheris_protectionClass"] = [CustomPropertyLevel.Object],
        ["autheris_columnProtectionClass"] = [CustomPropertyLevel.Property],
        ["autheris_minGroupSize"] = [CustomPropertyLevel.Object],
        ["autheris_nonPersonal"] = [CustomPropertyLevel.Object],
        ["autheris_requiredFilterColumns"] = [CustomPropertyLevel.Object],
        ["autheris_maskingRule"] = [CustomPropertyLevel.Property],
        ["autheris_enforcement"] = [CustomPropertyLevel.Contract, CustomPropertyLevel.Object],
        ["autheris_resultMaxAgeMinutes"] = [CustomPropertyLevel.Contract],
        ["autheris_objectKind"] = [CustomPropertyLevel.Object],
        ["autheris_indexes"] = [CustomPropertyLevel.Object],
        ["autheris_logicalTable"] = [CustomPropertyLevel.Object],
        ["autheris_tableRole"] = [CustomPropertyLevel.Object],
        ["autheris_mainTable"] = [CustomPropertyLevel.Object],
        ["autheris_terms"] = [CustomPropertyLevel.Object, CustomPropertyLevel.Property],
        ["autheris_hierarchies"] = [CustomPropertyLevel.Object],
        ["autheris_schema"] = [CustomPropertyLevel.Product],
        ["autheris_replacementProduct"] = [CustomPropertyLevel.Product],
        ["autheris_sunsetAt"] = [CustomPropertyLevel.Product],
    };

    /// <summary>All control keys with the levels they are allowed at, for tests and documentation.</summary>
    public static IReadOnlyDictionary<string, CustomPropertyLevel[]> Allowlist => Controls;

    /// <summary>Reads the <c>customProperties</c> field of <paramref name="owner"/>.</summary>
    public static CustomPropertySet Read(ObjectReader owner, CustomPropertyLevel level)
    {
        var items = owner.List("customProperties", (node, path) => ReadItem(owner.Context, node, path));
        return Build(items, level);
    }

    private static RawItem ReadItem(ReadContext context, YamlNode node, string path)
    {
        var item = ObjectReader.Open(context, node, path);
        _ = item.String("id", context.CustomPropertyIdSinceLatest);
        var key = item.RequiredString("property");
        _ = item.String("vendor", latestOnly: true);
        var description = item.String("description");
        if (!item.Has("value"))
        {
            throw ReadContext.Reject(DocumentRejection.MissingField, item.ChildPath("value"), node);
        }

        var value = item.Node("value");
        item.Finish();
        return new RawItem(context, key, value, description, path, node);
    }

    private static CustomPropertySet Build(IReadOnlyList<RawItem> items, CustomPropertyLevel level)
    {
        if (items.Count == 0)
        {
            return CustomPropertySet.Empty;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var controls = new ControlsBuilder();
        var informational = new List<InformationalProperty>();
        foreach (var item in items)
        {
            if (!seen.Add(item.Key))
            {
                throw ReadContext.Reject(DocumentRejection.DuplicateCustomProperty, item.Path, item.Node);
            }

            if (item.Key.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
            {
                if (!Controls.TryGetValue(item.Key, out var levels))
                {
                    throw ReadContext.Reject(DocumentRejection.UnknownCustomProperty, item.Path, item.Node);
                }

                if (Array.IndexOf(levels, level) < 0)
                {
                    throw ReadContext.Reject(DocumentRejection.MisplacedCustomProperty, item.Path, item.Node);
                }

                controls.Apply(item);
                continue;
            }

            if (!item.Context.IsInformationalKey(item.Key))
            {
                throw ReadContext.Reject(DocumentRejection.UnknownCustomProperty, item.Path, item.Node);
            }

            informational.Add(new InformationalProperty(item.Key, CanonicalText(item.Value, item.Path)));
        }

        return new CustomPropertySet(controls.ToControls(), informational);
    }

    internal static string CanonicalText(YamlNode? node, string path)
    {
        var text = TextOf(node);
        return text.Length > MaxInformationalValueLength ? throw ReadContext.Reject(DocumentRejection.InvalidCustomPropertyValue, path, node) : text;
    }

    /// <summary>The value as text: a scalar as it is, any other node as JSON.</summary>
    internal static string TextOf(YamlNode? node)
    {
        switch (node)
        {
            case null:
                return string.Empty;
            case YamlScalar scalar:
                return scalar.Value;
            default:
                var buffer = new ArrayBufferWriter<byte>();
                using (var writer = new Utf8JsonWriter(buffer))
                {
                    WriteJson(writer, node);
                }

                return Encoding.UTF8.GetString(buffer.WrittenSpan);
        }
    }

    private static void WriteJson(Utf8JsonWriter writer, YamlNode node)
    {
        switch (node)
        {
            case YamlScalar scalar:
                writer.WriteStringValue(scalar.Value);
                break;
            case YamlSequence sequence:
                writer.WriteStartArray();
                foreach (var item in sequence.Elements)
                {
                    WriteJson(writer, item);
                }

                writer.WriteEndArray();
                break;
            case YamlMapping mapping:
                writer.WriteStartObject();
                foreach (var entry in mapping.Entries)
                {
                    writer.WritePropertyName(entry.Key);
                    WriteJson(writer, entry.Value);
                }

                writer.WriteEndObject();
                break;
        }
    }

    private sealed record RawItem(ReadContext Context, string Key, YamlNode? Value, string? Description, string Path, YamlNode Node);

    private sealed class ControlsBuilder
    {
        private AutherisControls _controls = AutherisControls.None;

        public AutherisControls ToControls() => _controls;

        public void Apply(RawItem item)
        {
            var value = item.Value;
            switch (item.Key)
            {
                case "autheris_protectionClass":
                    _controls = _controls with { ProtectionClass = ProtectionOf(value, item) };
                    break;
                case "autheris_columnProtectionClass":
                    _controls = _controls with { ColumnProtectionClass = ProtectionOf(value, item) };
                    break;
                case "autheris_minGroupSize":
                    _controls = _controls with { MinGroupSize = (int)IntegerOf(value, 1, 1_000_000, item) };
                    break;
                case "autheris_nonPersonal":
                    _controls = _controls with { NonPersonal = new NonPersonalDeclaration(BooleanOf(value, item), ReasonOf(item)) };
                    break;
                case "autheris_requiredFilterColumns":
                    _controls = _controls with { RequiredFilterColumns = IdentifiersOf(value, 1, 64, 128, item) };
                    break;
                case "autheris_maskingRule":
                    _controls = _controls with { MaskingRule = RuleOf(value, item) };
                    break;
                case "autheris_enforcement":
                    _controls = _controls with { Enforcement = EnforcementOf(value, item) };
                    break;
                case "autheris_resultMaxAgeMinutes":
                    _controls = _controls with { ResultMaxAgeMinutes = (int)IntegerOf(value, 1, 525_600, item) };
                    break;
                case "autheris_objectKind":
                    _controls = _controls with { ObjectKind = IdentifierOf(value, 64, item) };
                    break;
                case "autheris_indexes":
                    _controls = _controls with { Indexes = TextsOf(value, 64, 512, item) };
                    break;
                case "autheris_logicalTable":
                    _controls = _controls with { LogicalTable = TextOf(value, 256, item) };
                    break;
                case "autheris_tableRole":
                    _controls = _controls with { TableRole = RoleOf(value, item) };
                    break;
                case "autheris_mainTable":
                    _controls = _controls with { MainTable = TextOf(value, GlossaryRules.MaxTableNameLength, item) };
                    break;
                case "autheris_terms":
                    _controls = _controls with { Terms = TermsOf(value, item) };
                    break;
                case "autheris_hierarchies":
                    _controls = _controls with { Hierarchies = HierarchiesOf(value, item) };
                    break;
                case "autheris_schema":
                    _controls = _controls with { ProductSchema = ProductNameOf(value, item) };
                    break;
                case "autheris_replacementProduct":
                    _controls = _controls with { ReplacementProduct = ReplacementOf(value, item) };
                    break;
                case "autheris_sunsetAt":
                    _controls = _controls with { SunsetAt = TimestampOf(value, item) };
                    break;
            }
        }

        private static DocumentRejectedException Bad(RawItem item) =>
            ReadContext.Reject(DocumentRejection.InvalidCustomPropertyValue, item.Path, item.Node);

        private static string ScalarOf(YamlNode? node, RawItem item) =>
            node is YamlScalar { IsNull: false } scalar ? scalar.Value : throw Bad(item);

        private static ProtectionClass ProtectionOf(YamlNode? node, RawItem item) =>
            DocumentClassifications.TryParseProtectionClass(ScalarOf(node, item), out var parsed)
                ? parsed
                : throw ReadContext.Reject(DocumentRejection.InvalidCustomPropertyValue, item.Path, item.Node, DocumentClassifications.ProtectionClassCodes);

        private static long IntegerOf(YamlNode? node, long min, long max, RawItem item)
        {
            if (node is YamlScalar scalar && scalar.TryGetInt64(out var value) && value >= min && value <= max)
            {
                return value;
            }

            throw Bad(item);
        }

        private static bool BooleanOf(YamlNode? node, RawItem item) =>
            node is YamlScalar scalar && scalar.TryGetBoolean(out var value) ? value : throw Bad(item);

        private static string ReasonOf(RawItem item)
        {
            if (item.Description?.Trim().Length > MaxReasonLength)
            {
                throw Bad(item);
            }

            var text = DiscoveryTextSanitizer.SanitizeText(item.Description, MaxReasonLength);
            return string.IsNullOrEmpty(text) ? throw ReadContext.Reject(DocumentRejection.MissingField, item.Path + ".description", item.Node) : text;
        }

        private static string[] IdentifiersOf(YamlNode? node, int min, int max, int maxLength, RawItem item)
        {
            if (node is not YamlSequence sequence || sequence.Elements.Count < min || sequence.Elements.Count > max)
            {
                throw Bad(item);
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var result = new string[sequence.Elements.Count];
            for (var i = 0; i < result.Length; i++)
            {
                result[i] = IdentifierOf(sequence.Elements[i], maxLength, item);
                if (!seen.Add(result[i]))
                {
                    throw Bad(item);
                }
            }

            return result;
        }

        private static string IdentifierOf(YamlNode? node, int maxLength, RawItem item)
        {
            var text = ScalarOf(node, item);
            return IsIdentifier(text, maxLength) ? text : throw Bad(item);
        }

        private static string RuleOf(YamlNode? node, RawItem item) => IdentifierOf(node, 64, item).ToUpperInvariant();

        private static DocumentEnforcement EnforcementOf(YamlNode? node, RawItem item)
        {
            var text = ScalarOf(node, item);
            if (text.Equals("WARN", StringComparison.OrdinalIgnoreCase))
            {
                return DocumentEnforcement.Warn;
            }

            return text.Equals("BLOCK", StringComparison.OrdinalIgnoreCase) ? DocumentEnforcement.Block : throw Bad(item);
        }

        private static string TextOf(YamlNode? node, int maxLength, RawItem item)
        {
            var text = ScalarOf(node, item);
            return text.Length == 0 || text.Length > maxLength || text.Any(char.IsControl) ? throw Bad(item) : text;
        }

        private static string[] TextsOf(YamlNode? node, int max, int maxLength, RawItem item)
        {
            if (node is not YamlSequence sequence || sequence.Elements.Count == 0 || sequence.Elements.Count > max)
            {
                throw Bad(item);
            }

            return sequence.Elements.Select(n => TextOf(n, maxLength, item)).ToArray();
        }

        private static GlossaryTableRole RoleOf(YamlNode? node, RawItem item) => GlossaryRules.TryParseRole(ScalarOf(node, item), out var role)
            ? role
            : throw ReadContext.Reject(DocumentRejection.InvalidCustomPropertyValue, item.Path, item.Node, [.. Enum.GetValues<GlossaryTableRole>().Select(GlossaryRules.ToWire)]);

        private static string[] TermsOf(YamlNode? node, RawItem item)
        {
            var ids = TextsOf(node, GlossaryRules.MaxTermsPerBinding, GlossaryRules.MaxIdLength, item);
            return ids.All(GlossaryRules.IsId) && ids.Distinct(StringComparer.OrdinalIgnoreCase).Count() == ids.Length ? ids : throw Bad(item);
        }

        private static List<HierarchyDeclaration> HierarchiesOf(YamlNode? node, RawItem item)
        {
            if (node is not YamlSequence sequence || sequence.Elements.Count == 0 || sequence.Elements.Count > 32)
            {
                throw Bad(item);
            }

            var result = new List<HierarchyDeclaration>(sequence.Elements.Count);
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in sequence.Elements)
            {
                if (entry is not YamlMapping mapping || mapping.Entries.Any(e => e.Key is not ("name" or "levels")) ||
                    !mapping.TryGetValue("name", out var name) || !mapping.TryGetValue("levels", out var levels))
                {
                    throw Bad(item);
                }

                var hierarchyName = TextOf(name, 128, item);
                if (!names.Add(hierarchyName))
                {
                    throw Bad(item);
                }

                var columns = IdentifiersOf(levels, 2, 16, 128, item);
                result.Add(new HierarchyDeclaration(hierarchyName, columns));
            }

            return result;
        }

        private static string ProductNameOf(YamlNode? node, RawItem item)
        {
            var text = ScalarOf(node, item);
            return IsProductName(text) ? text : throw Bad(item);
        }

        private static string ReplacementOf(YamlNode? node, RawItem item)
        {
            var text = ScalarOf(node, item);
            var dot = text.IndexOf('.', StringComparison.Ordinal);
            return dot > 0 && IsProductName(text[..dot]) && IsProductName(text[(dot + 1)..]) ? text : throw Bad(item);
        }

        private static DateTimeOffset TimestampOf(YamlNode? node, RawItem item)
        {
            var text = ScalarOf(node, item);
            return TryParseTimestamp(text, out var value) ? value : throw Bad(item);
        }
    }

    /// <summary>Parses a date (<c>yyyy-MM-dd</c>, midnight UTC) or a date-time with an offset to UTC. Never depends on the local time zone.</summary>
    internal static bool TryParseTimestamp(string text, out DateTimeOffset value)
    {
        value = default;
        if (text.Length is < 10 or > 40)
        {
            return false;
        }

        if (text.Length == 10)
        {
            if (!DateTime.TryParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
            {
                return false;
            }

            value = new DateTimeOffset(DateTime.SpecifyKind(date, DateTimeKind.Utc));
            return true;
        }

        var hasOffset = text.EndsWith('Z') || text.EndsWith('z') || (text.Length > 6 && (text[^6] is '+' or '-') && text[^3] == ':');
        if (!hasOffset || text[10] is not ('T' or 't'))
        {
            return false;
        }

        if (!DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
        {
            return false;
        }

        value = parsed.ToUniversalTime();
        return true;
    }

    internal static bool IsIdentifier(string text, int maxLength)
    {
        if (text.Length is 0 || text.Length > maxLength || !(char.IsAsciiLetter(text[0]) || text[0] == '_'))
        {
            return false;
        }

        foreach (var c in text)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '_'))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsProductName(string text)
    {
        if (text.Length is 0 or > 63 || !char.IsAsciiLetterLower(text[0]))
        {
            return false;
        }

        foreach (var c in text)
        {
            if (!(char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '_'))
            {
                return false;
            }
        }

        return true;
    }
}
