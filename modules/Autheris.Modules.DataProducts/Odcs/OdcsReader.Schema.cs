namespace Autheris.Modules.DataProducts.Odcs;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Yaml;
using Autheris.Application.Governance.Contracts;
using Autheris.Modules.DataProducts.Documents;

public static partial class OdcsReader
{
    private static OdcsSchemaObject ReadSchemaObject(ReadContext context, YamlNode node, string path)
    {
        var f = ObjectReader.Open(context, node, path);
        var id = StableId(f);
        var name = Bounded(f, "name", DataContractKeys.MaxSchemaLength);
        var physicalType = f.String("physicalType");
        var description = f.String("description");
        var businessName = f.String("businessName");
        var deprecated = f.Bool("deprecated", latestOnly: true) ?? false;
        var synonyms = CommonReaders.Synonyms(f, "synonyms", latestOnly: true);
        _ = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: false);
        var tags = f.Strings("tags");
        var custom = CustomPropertyReader.Read(f, CustomPropertyLevel.Object);

        var logicalType = f.String("logicalType");
        if (logicalType is not null && !string.Equals(logicalType, "object", StringComparison.Ordinal))
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("logicalType"), node);
        }

        var physicalName = PhysicalName(f, DataContractKeys.MaxSchemaLength);
        var granularity = f.String("dataGranularityDescription");
        var properties = f.List("properties", (n, p) => ReadProperty(context, n, p, isItem: false));
        var relationships = f.List("relationships", (n, p) => ReadRelationship(context, n, p, schemaLevel: true));
        var quality = f.List("quality", (n, p) => ReadQualityRule(context, n, p));
        var contextBlock = CommonReaders.Context(f, "context", allowShorthand: true, latestOnly: true, idLatestOnly: false);
        f.Finish();

        return new OdcsSchemaObject
        {
            Id = id,
            Name = name,
            PhysicalName = physicalName,
            PhysicalType = physicalType,
            BusinessName = businessName,
            Description = description,
            DataGranularityDescription = granularity,
            Deprecated = deprecated,
            Tags = tags,
            Synonyms = synonyms,
            Properties = properties,
            Relationships = relationships,
            Quality = quality,
            Context = contextBlock,
            Controls = custom.Controls,
            InformationalProperties = custom.Informational,
        };
    }

    private static OdcsProperty ReadProperty(ReadContext context, YamlNode node, string path, bool isItem) =>
        ReadPropertyFields(ObjectReader.Open(context, node, path), isItem);

    private static OdcsProperty ReadPropertyFields(ObjectReader f, bool isItem)
    {
        var context = f.Context;
        var node = f.Source;
        var id = StableId(f);
        var name = isItem ? f.String("name") ?? string.Empty : Bounded(f, "name", DataContractKeys.MaxColumnLength);
        var physicalType = f.String("physicalType");
        var description = f.String("description");
        var businessName = f.String("businessName");
        var deprecated = f.Bool("deprecated", latestOnly: true) ?? false;
        var synonyms = CommonReaders.Synonyms(f, "synonyms", latestOnly: true);
        _ = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: false);
        var tags = f.Strings("tags");
        var custom = CustomPropertyReader.Read(f, CustomPropertyLevel.Property);

        var logicalType = f.String("logicalType");
        var allowed = context.IsLatest ? OdcsSchemaTables.LogicalTypesV32 : OdcsSchemaTables.LogicalTypesV31;
        if (logicalType is not null && Array.IndexOf(allowed, logicalType) < 0)
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("logicalType"), node);
        }

        var options = ReadLogicalTypeOptions(f, context, logicalType);
        var primaryKey = f.Bool("primaryKey") ?? false;
        var primaryKeyPosition = Position(f, "primaryKeyPosition");
        var physicalName = PhysicalName(f, DataContractKeys.MaxColumnLength);
        var required = f.Bool("required") ?? false;
        var unique = f.Bool("unique") ?? false;
        var semanticType = f.String("semanticType", latestOnly: true);
        if (semanticType is not null && semanticType is not ("column" or "measure" or "dimension"))
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("semanticType"), node);
        }

        var partitioned = f.Bool("partitioned") ?? false;
        var partitionPosition = Position(f, "partitionKeyPosition");
        var classification = ReadClassification(f);
        if (classification?.ProtectionClass is { } named && custom.Controls.ColumnProtectionClass is { } own && named != own)
        {
            throw ReadContext.Reject(DocumentRejection.ConflictingClassification, f.ChildPath("classification"), node);
        }

        var critical = f.Bool("criticalDataElement") ?? false;
        DropTransformDetails(f);

        var relationships = f.List("relationships", (n, p) => ReadRelationship(context, n, p, schemaLevel: false));
        var quality = f.List("quality", (n, p) => ReadQualityRule(context, n, p));

        IReadOnlyList<OdcsProperty> properties = [];
        if (logicalType is null or "object")
        {
            properties = f.List("properties", (n, p) => ReadProperty(context, n, p, isItem: false));
        }

        OdcsProperty? items = null;
        if (logicalType is null or "array")
        {
            items = f.Object("items", reader => ReadPropertyFields(reader, isItem: true));
        }

        OdcsProperty? mapKey = null;
        OdcsProperty? mapValue = null;
        if (logicalType == "map" && context.IsLatest)
        {
            var map = f.Node("map");
            if (map is not null)
            {
                var mapReader = ObjectReader.Open(context, map, f.ChildPath("map"));
                mapKey = mapReader.Object("key", reader => ReadPropertyFields(reader, isItem: true))
                         ?? throw ReadContext.Reject(DocumentRejection.MissingField, mapReader.ChildPath("key"), map);
                mapValue = mapReader.Object("value", reader => ReadPropertyFields(reader, isItem: true))
                           ?? throw ReadContext.Reject(DocumentRejection.MissingField, mapReader.ChildPath("value"), map);
                mapReader.Finish();
            }
        }

        DropEnum(f);
        f.Finish();

        return new OdcsProperty
        {
            Id = id,
            Name = name,
            PhysicalName = physicalName,
            PhysicalType = physicalType,
            LogicalType = logicalType,
            LogicalTypeOptions = options,
            BusinessName = businessName,
            Description = description,
            Deprecated = deprecated,
            Required = required,
            Unique = unique,
            PrimaryKey = primaryKey,
            PrimaryKeyPosition = primaryKeyPosition,
            Partitioned = partitioned,
            PartitionKeyPosition = partitionPosition,
            CriticalDataElement = critical,
            SemanticType = semanticType,
            Classification = classification,
            Tags = tags,
            Synonyms = synonyms,
            Properties = properties,
            Items = items,
            MapKey = mapKey,
            MapValue = mapValue,
            Relationships = relationships,
            Quality = quality,
            Controls = custom.Controls,
            InformationalProperties = custom.Informational,
        };
    }

    private static int? Position(ObjectReader f, string name)
    {
        var value = f.Integer(name);
        if (value is null)
        {
            return null;
        }

        // -1 is the documented value for "not part of the key".
        return value is -1 or (>= 1 and <= 100_000) ? (int)value.Value : throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath(name));
    }

    private static DocumentClassification? ReadClassification(ObjectReader f)
    {
        var text = f.String("classification");
        if (text is null)
        {
            return null;
        }

        return DocumentClassifications.TryParse(text, out var classification)
            ? classification
            : throw ReadContext.Reject(DocumentRejection.UnknownClassification, f.ChildPath("classification"), allowed: DocumentClassifications.Codes);
    }

    /// <summary>Reads the fields that can disclose base objects or real values, validates their shape and drops them with a finding.</summary>
    private static void DropTransformDetails(ObjectReader f)
    {
        var dropped = false;
        dropped |= f.Has("encryptedName") && f.String("encryptedName") is not null;
        dropped |= f.Has("transformLogic") && f.String("transformLogic") is not null;
        dropped |= f.Has("transformDescription") && f.String("transformDescription") is not null;
        if (f.Has("transformSourceObjects"))
        {
            _ = f.Strings("transformSourceObjects");
            dropped = true;
        }

        if (dropped)
        {
            f.Context.Note(DocumentFindingCode.IgnoredTransformDetails, f.Path);
        }

        if (f.Has("examples"))
        {
            var examples = f.Node("examples");
            if (examples is null)
            {
                return;
            }

            if (examples is not YamlSequence)
            {
                throw ReadContext.Reject(DocumentRejection.WrongType, f.ChildPath("examples"), examples);
            }

            f.Context.Note(DocumentFindingCode.IgnoredExamples, f.Path);
        }
    }

    private static void DropEnum(ObjectReader f)
    {
        if (!f.Has("enum", latestOnly: true))
        {
            return;
        }

        var values = f.List("enum", (node, path) =>
        {
            var item = ObjectReader.Open(f.Context, node, path);
            if (!item.Has("value"))
            {
                throw ReadContext.Reject(DocumentRejection.MissingField, item.ChildPath("value"), node);
            }

            _ = item.Node("value");
            _ = item.String("label");
            _ = StableId(item);
            _ = item.String("description");
            _ = CustomPropertyReader.Read(item, CustomPropertyLevel.Other);
            _ = CommonReaders.Links(item, "authoritativeDefinitions", idLatestOnly: false);
            _ = item.Strings("tags");
            item.Finish();
            return 0;
        }, latestOnly: true);
        if (values.Count == 0)
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("enum"));
        }

        f.Context.Note(DocumentFindingCode.IgnoredEnumValues, f.Path);
    }

    private static IReadOnlyDictionary<string, string> ReadLogicalTypeOptions(ObjectReader f, ReadContext context, string? logicalType)
    {
        var node = f.Node("logicalTypeOptions");
        if (node is null)
        {
            return new Dictionary<string, string>();
        }

        var path = f.ChildPath("logicalTypeOptions");
        if (node is not YamlMapping mapping)
        {
            throw ReadContext.Reject(DocumentRejection.NotAMapping, path, node);
        }

        var table = context.IsLatest ? OdcsSchemaTables.LogicalTypeOptionsV32 : OdcsSchemaTables.LogicalTypeOptionsV31;
        HashSet<string> allowed;
        if (logicalType is null)
        {
            allowed = table.Where(e => e.Key != "vector").SelectMany(e => e.Value).ToHashSet(StringComparer.Ordinal);
        }
        else if (table.TryGetValue(logicalType, out var names))
        {
            allowed = names.ToHashSet(StringComparer.Ordinal);
        }
        else
        {
            allowed = [];
        }

        var result = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var entry in mapping.Entries)
        {
            if (!allowed.Contains(entry.Key))
            {
                throw ReadContext.Reject(DocumentRejection.UnknownField, path, entry.Value);
            }

            result[entry.Key] = entry.Value switch
            {
                YamlScalar scalar => scalar.Value,
                YamlSequence sequence when sequence.Elements.All(i => i is YamlScalar) =>
                    string.Join(",", sequence.Elements.Select(i => ((YamlScalar)i).Value)),
                _ => throw ReadContext.Reject(DocumentRejection.WrongType, path, entry.Value),
            };
        }

        return result;
    }

    private static OdcsRelationship ReadRelationship(ReadContext context, YamlNode node, string path, bool schemaLevel)
    {
        var f = ObjectReader.Open(context, node, path);
        var id = f.String("id", latestOnly: true);
        var type = f.String("type") ?? "foreignKey";
        if (!string.Equals(type, "foreignKey", StringComparison.Ordinal))
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("type"), node);
        }

        var from = ReadReferences(f, "from", required: schemaLevel, forbidden: !schemaLevel);
        var to = ReadReferences(f, "to", required: true, forbidden: false);
        if (schemaLevel && from.Count != to.Count)
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, path, node);
        }

        _ = CustomPropertyReader.Read(f, CustomPropertyLevel.Other);
        f.Finish();
        return new OdcsRelationship(id, type, from, to);
    }

    /// <summary>Reads a reference or a list of references (composite keys). A reference is stored for the plan to resolve; it is only checked for shape.</summary>
    private static IReadOnlyList<string> ReadReferences(ObjectReader f, string name, bool required, bool forbidden)
    {
        if (forbidden && f.Has(name))
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath(name));
        }

        var node = f.Node(name);
        if (node is null)
        {
            return required ? throw ReadContext.Reject(DocumentRejection.MissingField, f.ChildPath(name)) : [];
        }

        var path = f.ChildPath(name);
        if (node is YamlScalar single)
        {
            return [Reference(single.Value, path, node)];
        }

        if (node is YamlSequence sequence && sequence.Elements.Count > 0)
        {
            var list = new List<string>(sequence.Elements.Count);
            for (var i = 0; i < sequence.Elements.Count; i++)
            {
                list.Add(sequence.Elements[i] is YamlScalar item
                    ? Reference(item.Value, $"{path}[{i}]", item)
                    : throw ReadContext.Reject(DocumentRejection.WrongType, $"{path}[{i}]", sequence.Elements[i]));
            }

            return list;
        }

        throw ReadContext.Reject(DocumentRejection.WrongType, path, node);
    }

    private static string Reference(string value, string path, YamlNode node) =>
        value.Length is > 0 and <= 512 && !value.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))
            ? value
            : throw ReadContext.Reject(DocumentRejection.InvalidValue, path, node);
}
