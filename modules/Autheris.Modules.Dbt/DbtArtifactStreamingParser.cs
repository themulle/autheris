using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

public static partial class DbtArtifactStreamingParser
{
    public static async Task<IReadOnlyList<DbtModelDefinition>> ParseManifestStreamAsync(Stream stream, CancellationToken ct = default)
    {
        var result = await ParseManifestWithRelationshipsAsync(stream, ct).ConfigureAwait(false);
        return result.Models;
    }

    public static Task<DbtManifestParseResult> ParseManifestWithRelationshipsAsync(
        Stream stream,
        CancellationToken ct = default) =>
        ParseManifestWithRelationshipsAsync(
            stream,
            RelationCollector.MaxRelations,
            RelationCollector.MaxPendingDependsOn,
            ct);

    public static async Task<DbtManifestParseResult> ParseManifestWithRelationshipsAsync(
        Stream stream,
        int maxRelations,
        int maxPendingDependsOn = RelationCollector.MaxPendingDependsOn,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var models = new List<DbtModelDefinition>();
        var relations = new RelationCollector(maxRelations, maxPendingDependsOn);
        // Issue #392: node index and relations collected during the node pass, resolved once models and sources are indexed.
        var resolver = new DbtManifestReferenceResolver();
        // Declared keys per model unique id (constraints and unique tests may arrive in any node order).
        var keyBuilders = new Dictionary<string, DbtKeyParseBuilder>(StringComparer.OrdinalIgnoreCase);
        // config.meta.indexes / meta.indexes per model/source unique id (takes precedence over key tests).
        var metaIndexBuilders = new Dictionary<string, CatalogKeyDefinitionImport.Collector>(StringComparer.OrdinalIgnoreCase);
        var testToModels = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);

        string? metadataProjectName = null;
        bool metadataSeen = false;

        using var reader = new DbtManifestStreamReader(stream);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false) || reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException("Expected JSON object at dbt manifest root.");
        }

        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                break;
            }

            ct.ThrowIfCancellationRequested();

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException($"Expected top-level PropertyName in dbt manifest, found {reader.TokenType}.");
            }

            if (reader.ValueTextEquals("metadata"u8))
            {
                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                metadataProjectName = await ReadMetadataProjectNameAsync(reader, ct).ConfigureAwait(false);
                metadataSeen = true;
            }
            else if (reader.ValueTextEquals("nodes"u8))
            {
                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                if (reader.TokenType == JsonTokenType.StartObject)
                {
                    while (await reader.ReadAsync(ct).ConfigureAwait(false))
                    {
                        if (reader.TokenType == JsonTokenType.EndObject)
                        {
                            break;
                        }

                        ct.ThrowIfCancellationRequested();
                        if (reader.TokenType != JsonTokenType.PropertyName)
                        {
                            throw new JsonException($"Expected node PropertyName in manifest nodes, found {reader.TokenType}.");
                        }

                        var uniqueId = reader.GetString();
                        await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);

                        if (uniqueId.StartsWith("test.", StringComparison.OrdinalIgnoreCase))
                        {
                            await ReadTestNodeAsync(
                                reader,
                                uniqueId,
                                metadataProjectName,
                                metadataSeen,
                                relations,
                                keyBuilders,
                                testToModels,
                                ct).ConfigureAwait(false);
                        }
                        else if (uniqueId.StartsWith("model.", StringComparison.OrdinalIgnoreCase) ||
                                 uniqueId.StartsWith("seed.", StringComparison.OrdinalIgnoreCase))
                        {
                            await ReadModelOrSeedNodeAsync(
                                reader,
                                uniqueId,
                                resolver,
                                relations,
                                keyBuilders,
                                metaIndexBuilders,
                                models,
                                ct).ConfigureAwait(false);
                        }
                        else if (uniqueId.StartsWith("snapshot.", StringComparison.OrdinalIgnoreCase))
                        {
                            await ReadSnapshotNodeAsync(reader, uniqueId, resolver, ct).ConfigureAwait(false);
                        }
                        else
                        {
                            await reader.SkipValueAsync(ct).ConfigureAwait(false);
                        }
                    }
                }
                else
                {
                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                }
            }
            else if (reader.ValueTextEquals("sources"u8))
            {
                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                if (reader.TokenType == JsonTokenType.StartObject)
                {
                    while (await reader.ReadAsync(ct).ConfigureAwait(false))
                    {
                        if (reader.TokenType == JsonTokenType.EndObject)
                        {
                            break;
                        }

                        ct.ThrowIfCancellationRequested();
                        if (reader.TokenType != JsonTokenType.PropertyName)
                        {
                            throw new JsonException($"Expected source PropertyName in manifest sources, found {reader.TokenType}.");
                        }

                        var uniqueId = reader.GetString();
                        await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);

                        await ReadSourceNodeAsync(
                            reader,
                            uniqueId,
                            resolver,
                            relations,
                            metaIndexBuilders,
                            models,
                            ct).ConfigureAwait(false);
                    }
                }
                else
                {
                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                }
            }
            else
            {
                // Skip all unused top-level sections (macros, docs, parent_map, child_map, exposures, metrics, etc.) directly on the stream.
                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                await reader.SkipValueAsync(ct).ConfigureAwait(false);
            }
        }

        // Verify there is no trailing non-whitespace content after the root object.
        if (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            throw new JsonException("Unexpected trailing JSON content after dbt manifest root object.");
        }

        DbtRelationImport.ResolveAll(relations, resolver, metadataProjectName);

        for (var i = 0; i < models.Count; i++)
        {
            var id = models[i].UniqueId;
            var declared = metaIndexBuilders.TryGetValue(id, out var metaBuilder)
                ? ToMetaIndexDeclaredKeys(metaBuilder)
                : keyBuilders.TryGetValue(id, out var keyBuilder) ? keyBuilder.ToDeclaredKeys() : null;
            if (declared is not null)
            {
                models[i] = models[i] with { DeclaredKeys = declared };
            }
        }

        var warnings = relations.Finish();
        return new DbtManifestParseResult(models, relations.Relationships, warnings, testToModels)
        {
            SkippedRelationsTotal = relations.SkippedRelationsTotal,
            SkippedRelations = relations.SkippedRelations,
            SkippedRelationsTruncated = relations.SkippedRelationsTruncated
        };
    }

    private static string ReadConstraintTarget(JsonElement constraint) =>
        constraint.TryGetProperty("to", out var to) && to.ValueKind == JsonValueKind.String ? to.GetString() ?? "" : "";

    /// <summary>
    /// Reads a property from dbt <c>test_metadata.kwargs</c>, preferring a non-null top-level property and falling back
    /// to a nested <c>arguments</c> object (dbt &gt;= 1.10 format).
    /// </summary>
    internal static bool TryGetKwargProperty(JsonElement kwargs, string property, out JsonElement value)
    {
        if (kwargs.ValueKind == JsonValueKind.Object)
        {
            if (kwargs.TryGetProperty(property, out value) && value.ValueKind != JsonValueKind.Null)
            {
                return true;
            }

            if (kwargs.TryGetProperty("arguments", out var args) &&
                args.ValueKind == JsonValueKind.Object &&
                args.TryGetProperty(property, out value) &&
                value.ValueKind != JsonValueKind.Null)
            {
                return true;
            }
        }

        value = default;
        return false;
    }

    /// <summary>
    /// Reads an ordered string array for a relation key. At most <c>MaxKeyColumns + 1</c> elements are read (one more than allowed
    /// is enough to report TOO_WIDE); a non-string element becomes an empty string and is rejected later as invalid.
    /// </summary>
    internal static List<string> ReadKeyArray(JsonElement owner, string property)
    {
        if (!owner.TryGetProperty(property, out var array))
        {
            return [];
        }

        return ReadKeyArrayValue(array);
    }

    internal static List<string> ReadKeyArrayValue(JsonElement array)
    {
        var result = new List<string>();
        if (array.ValueKind != JsonValueKind.Array)
        {
            return result;
        }

        foreach (var item in array.EnumerateArray())
        {
            result.Add(item.ValueKind == JsonValueKind.String ? item.GetString() ?? "" : "");
            if (result.Count > RelationKeyRules.MaxKeyColumns)
            {
                break;
            }
        }

        return result;
    }

    private static DbtKeyParseBuilder GetKeyBuilder(Dictionary<string, DbtKeyParseBuilder> builders, string uniqueId)
    {
        if (!builders.TryGetValue(uniqueId, out var builder))
        {
            builder = new DbtKeyParseBuilder();
            builders[uniqueId] = builder;
        }

        return builder;
    }

    /// <summary>Reads a string array of at most the key limit; null (invalid) for any other shape. The length is checked before enumerating.</summary>
    private static List<string>? ReadColumnArray(JsonElement owner, string property)
    {
        if (!owner.TryGetProperty(property, out var array) || array.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var length = array.GetArrayLength();
        if (length is 0 or > TableKeyDefinitionValidator.MaxColumnsPerKey)
        {
            return null;
        }

        var result = new List<string>(length);
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString()))
            {
                return null;
            }

            result.Add(item.GetString()!);
        }

        return result;
    }

    /// <summary>A model-level (<paramref name="columnName"/> null) or column-level dbt constraint of type primary_key or unique.</summary>
    private static void CollectKeyConstraint(
        DbtKeyParseBuilder builder,
        JsonElement constraint,
        string uniqueId,
        RelationCollector warnings,
        string? columnName,
        List<string>? columnLevelPrimaryKey = null)
    {
        if (constraint.ValueKind != JsonValueKind.Object ||
            !constraint.TryGetProperty("type", out var typeProp) ||
            typeProp.ValueKind != JsonValueKind.String)
        {
            return;
        }

        var type = typeProp.GetString();
        var isPrimaryKey = string.Equals(type, "primary_key", StringComparison.OrdinalIgnoreCase);
        var isUnique = string.Equals(type, "unique", StringComparison.OrdinalIgnoreCase);
        if (!isPrimaryKey && !isUnique)
        {
            return;
        }

        if (columnName is not null)
        {
            if (isPrimaryKey)
            {
                columnLevelPrimaryKey?.Add(columnName);
            }
            else if (!KeyColumnSpec.IsPlainColumnIdentifier(columnName))
            {
                builder.RecordSkippedInvalid(DbtSyncReasonCodes.KeyInvalidColumns, sourceTestId: null, uniqueId, warnings);
            }
            else
            {
                builder.TryAddUnique([columnName], directions: null, sourceTestId: null, uniqueId, warnings);
            }

            return;
        }

        var columns = ReadKeyColumnArray(constraint, "columns", out var directions, rejectExpressions: true);
        if (isPrimaryKey)
        {
            builder.AddPrimaryKey(columns, directions, uniqueId, warnings);
        }
        else if (columns is null)
        {
            builder.RecordSkippedInvalid(DbtSyncReasonCodes.KeyInvalidColumns, sourceTestId: null, uniqueId, warnings);
        }
        else
        {
            builder.TryAddUnique(columns, directions, sourceTestId: null, uniqueId, warnings);
        }
    }

    /// <summary>
    /// Like <see cref="ReadColumnArray"/> for constraint columns that may carry a direction (<see cref="KeyColumnSpec"/>). Null (invalid) for any
    /// other shape; <paramref name="directions"/> is null when no column is descending.
    /// </summary>
    private static List<string>? ReadKeyColumnArray(
        JsonElement owner,
        string property,
        out List<KeyColumnDirection>? directions,
        bool rejectExpressions = false)
    {
        if (!owner.TryGetProperty(property, out var array))
        {
            directions = null;
            return null;
        }

        return ReadKeyColumnArrayValue(array, out directions, rejectExpressions);
    }

    private static List<string>? ReadKeyColumnArrayValue(
        JsonElement array,
        out List<KeyColumnDirection>? directions,
        bool rejectExpressions = false)
    {
        directions = null;
        if (array.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var length = array.GetArrayLength();
        if (length is 0 or > TableKeyDefinitionValidator.MaxColumnsPerKey)
        {
            return null;
        }

        var names = new List<string>(length);
        var parsedDirections = new List<KeyColumnDirection>(length);
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String ||
                !KeyColumnSpec.TryParse(item.GetString(), out var column, out var direction) ||
                (rejectExpressions && !KeyColumnSpec.IsPlainColumnIdentifier(column)))
            {
                return null;
            }

            names.Add(column);
            parsedDirections.Add(direction);
        }

        directions = KeyDirections.AnyDescending(parsedDirections) ? parsedDirections : null;
        return names;
    }

    /// <summary>dbt <c>unique</c> and <c>unique_combination_of_columns</c> (or alias <c>unique_combination</c>) tests declare a unique constraint on the attached model.</summary>
    private static void CollectUniqueTestFromStream(
        string testId,
        string testName,
        JsonElement? kwargs,
        DbtTestConfig testConfig,
        string? attached,
        IReadOnlyList<string> eligibleDependsOn,
        Dictionary<string, DbtKeyParseBuilder> builders,
        RelationCollector warnings)
    {
        var isUnique = string.Equals(testName, "unique", StringComparison.OrdinalIgnoreCase);
        var isCombination = string.Equals(testName, "unique_combination_of_columns", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(testName, "unique_combination", StringComparison.OrdinalIgnoreCase);
        if (!isUnique && !isCombination)
        {
            return;
        }

        if (!IsUniqueTestEligible(testId, testConfig, kwargs, attached, eligibleDependsOn, warnings))
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(attached))
        {
            // Without attached_node the key attaches only to the single eligible depends_on node (model, seed, snapshot or source).
            var eligible = DbtRelationReferenceResolution.DistinctEligible(eligibleDependsOn);
            if (eligible.Count != 1)
            {
                warnings.Warn($"Key test '{DbtIdentifierSanitizer.ForLog(testId)}' skipped: AMBIGUOUS_ATTACHMENT");
                return;
            }

            attached = eligible[0];
        }

        var builder = GetKeyBuilder(builders, attached!);
        if (kwargs is not { ValueKind: JsonValueKind.Object } kwargsObj)
        {
            builder.RecordSkippedInvalid(DbtSyncReasonCodes.KeyInvalidColumns, testId, attached!, warnings);
            return;
        }

        if (isCombination)
        {
            if (!TryGetKwargProperty(kwargsObj, "combination_of_columns", out var comboArray))
            {
                builder.RecordSkippedInvalid(DbtSyncReasonCodes.KeyInvalidColumns, testId, attached!, warnings);
                return;
            }

            var columns = ReadKeyColumnArrayValue(comboArray, out var directions, rejectExpressions: true);
            if (columns is null)
            {
                builder.RecordSkippedInvalid(DbtSyncReasonCodes.KeyInvalidColumns, testId, attached!, warnings);
                return;
            }

            builder.TryAddUnique(columns, directions, testId, attached!, warnings);
        }
        else if (TryGetKwargProperty(kwargsObj, "column_name", out var columnProp) &&
                 columnProp.ValueKind == JsonValueKind.String &&
                 KeyColumnSpec.TryParse(columnProp.GetString(), out var columnName, out var direction) &&
                 KeyColumnSpec.IsPlainColumnIdentifier(columnName))
        {
            IReadOnlyList<KeyColumnDirection>? directions = direction == KeyColumnDirection.Descending
                ? [direction]
                : null;
            builder.TryAddUnique([columnName], directions, testId, attached!, warnings);
        }
        else
        {
            builder.RecordSkippedInvalid(DbtSyncReasonCodes.KeyInvalidColumns, testId, attached!, warnings);
        }
    }

    private static void CollectMetaIndexes(
        string uniqueId,
        JsonElement? configMeta,
        JsonElement? nodeMeta,
        Dictionary<string, CatalogKeyDefinitionImport.Collector> builders,
        RelationCollector warnings)
    {
        if (!TryGetMetaIndexes(configMeta, nodeMeta, out var indexesElem))
        {
            return;
        }

        var collector = new CatalogKeyDefinitionImport.Collector();
        builders[uniqueId] = collector;

        if (indexesElem.ValueKind != JsonValueKind.Array)
        {
            FailMetaIndexes(collector, warnings, uniqueId, "META_INDEXES_INVALID_SHAPE");
            return;
        }

        var count = indexesElem.GetArrayLength();
        if (count > TableKeyDefinitionValidator.MaxIndexesPerTable + 1)
        {
            FailMetaIndexes(collector, warnings, uniqueId, "INDEXES_TOO_MANY");
            return;
        }

        foreach (var entry in indexesElem.EnumerateArray())
        {
            if (!TryCollectMetaIndexEntry(entry, collector, out var rule))
            {
                FailMetaIndexes(collector, warnings, uniqueId, rule);
                return;
            }
        }

        if (collector.HasDeclaration)
        {
            var knownColumns = (collector.PrimaryKey ?? [])
                .Concat(collector.Indexes!.SelectMany(static idx => idx.Columns))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(static c => new TableColumn { ColumnName = c })
                .ToArray();
            try
            {
                TableKeyDefinitionValidator.Validate(new TableMetadata
                {
                    Identifier = new TableIdentifier("dbt", "meta", "validation"),
                    Columns = knownColumns,
                    PrimaryKeyColumns = collector.PrimaryKey ?? Array.Empty<string>(),
                    PrimaryKeyDirections = collector.PrimaryKeyDirections ?? Array.Empty<KeyColumnDirection>(),
                    Indexes = collector.Indexes!
                });
            }
            catch (TableDefinitionException ex)
            {
                FailMetaIndexes(collector, warnings, uniqueId, ex.RuleCode);
            }
        }
    }

    private static bool TryCollectMetaIndexEntry(
        JsonElement entry,
        CatalogKeyDefinitionImport.Collector collector,
        out string errorRule)
    {
        errorRule = "META_INDEXES_INVALID_ENTRY";
        if (entry.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var hasPrimaryKeyFlag = TryReadOptionalBool(entry, "primary_key", out var isPrimaryKey, out var pkValid);
        var hasUniqueFlag = TryReadOptionalBool(entry, "unique", out var isUnique, out var uniqueValid);
        _ = TryReadOptionalBool(entry, "clustered", out _, out var clusteredValid);
        if (!pkValid || !uniqueValid || !clusteredValid)
        {
            errorRule = "META_INDEXES_INVALID_FLAG";
            return false;
        }

        if (hasPrimaryKeyFlag && isPrimaryKey && hasUniqueFlag && !isUnique)
        {
            errorRule = "META_INDEXES_CONFLICTING_FLAGS";
            return false;
        }

        string? explicitName = null;
        if (entry.TryGetProperty("name", out var nameProp) && nameProp.ValueKind != JsonValueKind.Null)
        {
            if (nameProp.ValueKind != JsonValueKind.String || !TableKeyDefinitionValidator.IsValidIndexName(nameProp.GetString()))
            {
                errorRule = "INDEX_NAME_INVALID";
                return false;
            }

            explicitName = nameProp.GetString();
        }

        var columns = ReadKeyColumnArray(entry, "columns", out var directions);
        if (columns is null)
        {
            errorRule = "META_INDEXES_INVALID_COLUMNS";
            return false;
        }

        if (isPrimaryKey)
        {
            collector.AddPrimaryKey(columns, directions);
        }
        else
        {
            collector.AddIndex(columns, isUnique, explicitName, directions);
        }

        if (collector.Invalid)
        {
            errorRule = collector.InvalidRule ?? "META_INDEXES_INVALID_ENTRY";
            return false;
        }

        return true;
    }

    private static bool TryGetMetaIndexes(JsonElement? configMeta, JsonElement? nodeMeta, out JsonElement indexesElem)
    {
        if (configMeta is { ValueKind: JsonValueKind.Object } cfgMeta &&
            cfgMeta.TryGetProperty("indexes", out indexesElem))
        {
            return true;
        }

        if (nodeMeta is { ValueKind: JsonValueKind.Object } meta &&
            meta.TryGetProperty("indexes", out indexesElem))
        {
            return true;
        }

        indexesElem = default;
        return false;
    }

    private static bool TryReadOptionalBool(JsonElement owner, string property, out bool value, out bool isValid)
    {
        if (!owner.TryGetProperty(property, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            value = false;
            isValid = true;
            return false;
        }

        if (prop.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            value = prop.GetBoolean();
            isValid = true;
            return true;
        }

        value = false;
        isValid = false;
        return false;
    }

    private static void FailMetaIndexes(
        CatalogKeyDefinitionImport.Collector collector,
        RelationCollector warnings,
        string uniqueId,
        string ruleCode)
    {
        collector.MarkInvalid(ruleCode);
        warnings.Warn($"Node '{uniqueId}' declared an invalid meta.indexes entry ({ruleCode}); the declaration was dropped.");
    }

    private static DbtDeclaredKeys? ToMetaIndexDeclaredKeys(CatalogKeyDefinitionImport.Collector collector) =>
        collector.Invalid ? new DbtDeclaredKeys(null, [], true, InvalidRule: collector.InvalidRule, IsMetaIndexes: true, HasParseWarning: true)
        : !collector.HasDeclaration ? null
        : new DbtDeclaredKeys(
            collector.PrimaryKey,
            collector.Indexes!.Where(static i => i.IsUnique).Select(static i => i.Columns).ToList(),
            false,
            collector.PrimaryKeyDirections,
            collector.Indexes!.Where(static i => i.IsUnique).Select(static i => i.Directions).ToList(),
            collector.Indexes,
            IsMetaIndexes: true);

    public static string ExtractModelName(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        var trimmed = raw.Trim();
        var refMatch = System.Text.RegularExpressions.Regex.Match(
            trimmed,
            @"ref\s*\(\s*['""]([^'""]+)['""]\s*\)",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (refMatch.Success)
        {
            return refMatch.Groups[1].Value;
        }

        // B-04: Support source('source_name', 'table_name')
        var sourceMatch = System.Text.RegularExpressions.Regex.Match(
            trimmed,
            @"source\s*\(\s*['""]([^'""]+)['""]\s*,\s*['""]([^'""]+)['""]\s*\)",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (sourceMatch.Success)
        {
            return $"{sourceMatch.Groups[1].Value}.{sourceMatch.Groups[2].Value}";
        }

        var parts = trimmed.Split('.');
        return parts[^1];
    }

    private const int MaxSyntheticSampleKeysPerRow = 256;
    private const int MaxSyntheticSampleStringLength = 256;
    private const int MaxSyntheticSampleRows = 50;
    private const int MaxSyntheticSampleArtifactBytes = 64 * 1024;

    /// <summary>
    /// Extracts inline synthetic sample rows from a dbt <c>meta.synthetic_samples</c> array. Only inline JSON arrays of
    /// objects are accepted; string values (including would-be file paths) are never interpreted, so the file system
    /// is never touched. Rows, cell lengths and serialized payload size are capped and unknown keys are dropped.
    /// </summary>
    internal static IReadOnlyList<IReadOnlyDictionary<string, object?>>? ExtractSyntheticSamples(
        JsonElement metaProp,
        IReadOnlyCollection<string> modelColumns) =>
        ExtractSyntheticSamplesCore(metaProp, modelColumns).Samples;

    private static (IReadOnlyList<IReadOnlyDictionary<string, object?>>? Samples, bool SizeExceeded) ExtractSyntheticSamplesCore(
        JsonElement metaProp,
        IReadOnlyCollection<string> modelColumns)
    {
        if (!metaProp.TryGetProperty("synthetic_samples", out var sampleElem))
        {
            return (null, false);
        }

        if (sampleElem.ValueKind != JsonValueKind.Array)
        {
            return (null, false);
        }

        var allowedColumns = new HashSet<string>(modelColumns, StringComparer.OrdinalIgnoreCase);
        var list = new List<IReadOnlyDictionary<string, object?>>();
        var estimatedBytes = 2;
        var sizeExceeded = false;
        foreach (var item in sampleElem.EnumerateArray())
        {
            if (list.Count >= MaxSyntheticSampleRows)
            {
                break;
            }

            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            var keys = 0;
            foreach (var prop in item.EnumerateObject())
            {
                if (++keys > MaxSyntheticSampleKeysPerRow)
                {
                    break;
                }

                if (!allowedColumns.Contains(prop.Name))
                {
                    continue;
                }

                switch (prop.Value.ValueKind)
                {
                    case JsonValueKind.String:
                        var text = prop.Value.GetString();
                        if (text is null || text.Length <= MaxSyntheticSampleStringLength)
                        {
                            dict[prop.Name] = text;
                        }
                        break;
                    case JsonValueKind.Number:
                    case JsonValueKind.True:
                    case JsonValueKind.False:
                    case JsonValueKind.Null:
                        dict[prop.Name] = ConvertJsonElement(prop.Value);
                        break;
                }
            }

            if (dict.Count > 0)
            {
                var rowBytes = JsonSerializer.SerializeToUtf8Bytes(dict).Length + 1;
                if (estimatedBytes + rowBytes > MaxSyntheticSampleArtifactBytes)
                {
                    sizeExceeded = true;
                    break;
                }

                estimatedBytes += rowBytes;
                list.Add(dict);
            }
        }

        return (list.Count > 0 ? list : null, sizeExceeded);
    }

    private static object? ConvertJsonElement(JsonElement elem) =>
        elem.ValueKind switch
        {
            JsonValueKind.String => elem.GetString(),
            JsonValueKind.Number => elem.TryGetInt64(out var l) ? l : elem.TryGetDouble(out var d) ? d : elem.GetRawText(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Null => null,
            _ => elem.GetRawText()
        };
}
