namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public static partial class DbtArtifactStreamingParser
{
    private static async Task<string?> ReadMetadataProjectNameAsync(DbtManifestStreamReader reader, CancellationToken ct)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            await reader.SkipValueAsync(ct).ConfigureAwait(false);
            return null;
        }

        string? projectName = null;
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                return projectName;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException($"Expected PropertyName in metadata object, found {reader.TokenType}.");
            }

            var isProjectName = reader.ValueTextEquals("project_name"u8);
            if (!await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                throw new JsonException("Unexpected end of JSON stream in metadata object.");
            }

            if (isProjectName && reader.TokenType == JsonTokenType.String)
            {
                projectName = reader.GetString();
            }
            else
            {
                await reader.SkipValueAsync(ct).ConfigureAwait(false);
            }
        }

        throw new JsonException("Unexpected end of JSON stream while reading metadata object.");
    }

    private static async Task ReadTestNodeAsync(
        DbtManifestStreamReader reader,
        string testUniqueId,
        string? metadataProjectName,
        bool metadataSeen,
        RelationCollector relations,
        Dictionary<string, DbtKeyParseBuilder> keyBuilders,
        Dictionary<string, IReadOnlyList<string>> testToModels,
        CancellationToken ct)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            await reader.SkipValueAsync(ct).ConfigureAwait(false);
            return;
        }

        string? attachedNode = null;
        string? packageName = null;
        IReadOnlyList<string>? rawDependsOn = null;
        string? testName = null;
        bool hasTestMetadata = false;
        bool hasNamespace = false;
        bool namespaceInvalidType = false;
        string? namespaceValue = null;
        JsonDocument? kwargsDoc = null;
        bool? configEnabled = null;
        string? configWhere = null;
        string? configSeverity = null;
        bool? configStoreFailures = null;
        bool? rootEnabled = null;
        string? rootWhere = null;
        string? rootSeverity = null;
        bool? rootStoreFailures = null;

        try
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    break;
                }

                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    throw new JsonException($"Expected PropertyName in test node '{testUniqueId}', found {reader.TokenType}.");
                }

                if (reader.ValueTextEquals("attached_node"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.String)
                    {
                        attachedNode = reader.GetString();
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("package_name"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.String)
                    {
                        packageName = reader.GetString();
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("depends_on"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    rawDependsOn = await ReadDependsOnNodesAsync(reader, ct).ConfigureAwait(false);
                }
                else if (reader.ValueTextEquals("test_metadata"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.StartObject)
                    {
                        hasTestMetadata = true;
                        kwargsDoc?.Dispose();
                        kwargsDoc = null;
                        testName = null;
                        hasNamespace = false;
                        namespaceInvalidType = false;
                        namespaceValue = null;

                        while (await reader.ReadAsync(ct).ConfigureAwait(false))
                        {
                            if (reader.TokenType == JsonTokenType.EndObject)
                            {
                                break;
                            }

                            if (reader.TokenType != JsonTokenType.PropertyName)
                            {
                                throw new JsonException($"Expected PropertyName in test_metadata, found {reader.TokenType}.");
                            }

                            if (reader.ValueTextEquals("name"u8))
                            {
                                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                                if (reader.TokenType == JsonTokenType.String)
                                {
                                    testName = reader.GetString();
                                }
                                else
                                {
                                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                                }
                            }
                            else if (reader.ValueTextEquals("namespace"u8))
                            {
                                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                                hasNamespace = true;
                                if (reader.TokenType == JsonTokenType.String)
                                {
                                    namespaceValue = reader.GetString();
                                    namespaceInvalidType = false;
                                }
                                else if (reader.TokenType == JsonTokenType.Null)
                                {
                                    namespaceValue = null;
                                    namespaceInvalidType = false;
                                }
                                else
                                {
                                    namespaceValue = null;
                                    namespaceInvalidType = true;
                                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                                }
                            }
                            else if (reader.ValueTextEquals("kwargs"u8))
                            {
                                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                                // Skip kwargs without materializing for non-relationship/non-unique tests (e.g. not_null, accepted_values).
                                if (testName is not null && !IsRelevantTestName(testName))
                                {
                                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                                }
                                else if (reader.TokenType == JsonTokenType.StartObject)
                                {
                                    kwargsDoc?.Dispose();
                                    kwargsDoc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
                                }
                                else
                                {
                                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                                }
                            }
                            else
                            {
                                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                                await reader.SkipValueAsync(ct).ConfigureAwait(false);
                            }
                        }
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("config"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.StartObject)
                    {
                        (configEnabled, configWhere, configSeverity, configStoreFailures) =
                            await ReadTestConfigObjectAsync(reader, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("enabled"u8))
                {
                    rootEnabled = await ReadOptionalBooleanAsync(reader, ct).ConfigureAwait(false);
                }
                else if (reader.ValueTextEquals("where"u8))
                {
                    rootWhere = await ReadOptionalStringAsync(reader, ct).ConfigureAwait(false);
                }
                else if (reader.ValueTextEquals("severity"u8))
                {
                    rootSeverity = await ReadOptionalStringAsync(reader, ct).ConfigureAwait(false);
                }
                else if (reader.ValueTextEquals("store_failures"u8))
                {
                    rootStoreFailures = await ReadOptionalBooleanAsync(reader, ct).ConfigureAwait(false);
                }
                else
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                }
            }

            // Build eligible depends_on list (capped at MaxDependsOn) once for both relation and unique key tests.
            var eligibleDependsOn = FilterEligibleDependsOn(rawDependsOn);
            var testConfig = DbtTestConfig.Merge(
                configEnabled,
                configWhere,
                configSeverity,
                configStoreFailures,
                rootEnabled,
                rootWhere,
                rootSeverity,
                rootStoreFailures);

            if (hasTestMetadata && testName is not null && IsRelevantTestName(testName))
            {
                if (IsRelationshipTestName(testName))
                {
                    if (!testConfig.Enabled)
                    {
                        relations.Warn($"Relation test '{DbtIdentifierSanitizer.ForLog(testUniqueId)}' skipped: {DbtSyncReasonCodes.RelationTestDisabled}");
                    }
                    else
                    {
                        var kwargsElement = kwargsDoc?.RootElement ?? default;
                        DbtRelationImport.CollectTestFromStream(
                            testUniqueId,
                            testName,
                            hasNamespace,
                            namespaceInvalidType,
                            namespaceValue,
                            kwargsElement,
                            attachedNode,
                            packageName,
                            eligibleDependsOn,
                            metadataProjectName,
                            metadataSeen,
                            relations);
                    }
                }

                CollectUniqueTestFromStream(
                    testUniqueId,
                    testName,
                    kwargsDoc?.RootElement,
                    testConfig,
                    attachedNode,
                    eligibleDependsOn,
                    keyBuilders,
                    relations);
            }

            // Collect test target model mappings for circuit breaker attribution.
            var targetModels = BuildTestTargetModels(attachedNode, rawDependsOn);
            if (targetModels is not null)
            {
                testToModels[testUniqueId] = targetModels;
            }
        }
        finally
        {
            kwargsDoc?.Dispose();
        }
    }

    private static bool IsRelationshipTestName(string testName) =>
        string.Equals(testName, "relationships", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(testName, "relationships_combination", StringComparison.OrdinalIgnoreCase);

    private static bool IsRelevantTestName(string testName) =>
        IsRelationshipTestName(testName) ||
        string.Equals(testName, "unique", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(testName, "unique_combination_of_columns", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(testName, "unique_combination", StringComparison.OrdinalIgnoreCase);

    private static List<string> FilterEligibleDependsOn(IReadOnlyList<string>? rawDependsOn)
    {
        if (rawDependsOn is null || rawDependsOn.Count == 0)
        {
            return [];
        }

        var result = new List<string>(Math.Min(rawDependsOn.Count, DbtRelationReferenceResolution.MaxDependsOn));
        for (var i = 0; i < rawDependsOn.Count; i++)
        {
            var id = rawDependsOn[i];
            if (id.Length > 0 && DbtRelationReferenceResolution.IsEligible(id))
            {
                result.Add(id);
                if (result.Count >= DbtRelationReferenceResolution.MaxDependsOn)
                {
                    break;
                }
            }
        }

        return result;
    }

    private static List<string>? BuildTestTargetModels(string? attachedNode, IReadOnlyList<string>? rawDependsOn)
    {
        List<string>? targetModels = null;
        if (!string.IsNullOrWhiteSpace(attachedNode))
        {
            targetModels = [attachedNode];
        }

        if (rawDependsOn is not null)
        {
            for (var i = 0; i < rawDependsOn.Count; i++)
            {
                var dnStr = rawDependsOn[i];
                if (!string.IsNullOrWhiteSpace(dnStr) &&
                    (dnStr.StartsWith("model.", StringComparison.OrdinalIgnoreCase) ||
                     dnStr.StartsWith("source.", StringComparison.OrdinalIgnoreCase) ||
                     dnStr.StartsWith("seed.", StringComparison.OrdinalIgnoreCase)))
                {
                    targetModels ??= new List<string>(2);
                    if (!targetModels.Contains(dnStr, StringComparer.OrdinalIgnoreCase))
                    {
                        targetModels.Add(dnStr);
                    }
                }
            }
        }

        return targetModels;
    }

    private static async Task ReadSnapshotNodeAsync(
        DbtManifestStreamReader reader,
        string uniqueId,
        DbtManifestReferenceResolver resolver,
        CancellationToken ct)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            await reader.SkipValueAsync(ct).ConfigureAwait(false);
            return;
        }

        string name = "";
        string? packageName = null;
        string? version = null;

        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                resolver.RegisterNode(uniqueId, name, packageName, version);
                return;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException($"Expected PropertyName in snapshot node '{uniqueId}', found {reader.TokenType}.");
            }

            if (reader.ValueTextEquals("name"u8))
            {
                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                if (reader.TokenType == JsonTokenType.String)
                {
                    name = reader.GetString();
                }
                else
                {
                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                }
            }
            else if (reader.ValueTextEquals("package_name"u8))
            {
                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                if (reader.TokenType == JsonTokenType.String)
                {
                    packageName = reader.GetString();
                }
                else
                {
                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                }
            }
            else if (reader.ValueTextEquals("version"u8))
            {
                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                if (reader.TokenType == JsonTokenType.String)
                {
                    version = reader.GetString();
                }
                else if (reader.TokenType == JsonTokenType.Number)
                {
                    version = reader.GetRawText();
                }
                else
                {
                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                }
            }
            else
            {
                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                await reader.SkipValueAsync(ct).ConfigureAwait(false);
            }
        }

        throw new JsonException($"Unexpected end of JSON stream while reading snapshot node '{uniqueId}'.");
    }

    private static async Task ReadModelOrSeedNodeAsync(
        DbtManifestStreamReader reader,
        string uniqueId,
        DbtManifestReferenceResolver resolver,
        RelationCollector relations,
        Dictionary<string, DbtKeyParseBuilder> keyBuilders,
        Dictionary<string, CatalogKeyDefinitionImport.Collector> metaIndexBuilders,
        List<DbtModelDefinition> models,
        CancellationToken ct)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            await reader.SkipValueAsync(ct).ConfigureAwait(false);
            return;
        }

        string name = "";
        string? alias = null;
        string? packageName = null;
        string? version = null;
        string database = "";
        string schema = "";
        string? description = null;
        string materialization = "table";
        bool contractEnforced = false;
        IReadOnlyList<string> tags = Array.Empty<string>();
        IReadOnlyList<string> rawDependsOn = Array.Empty<string>();
        Dictionary<string, DbtColumnDefinition> columns = new(StringComparer.OrdinalIgnoreCase);

        JsonDocument? metaDoc = null;
        JsonDocument? configMetaDoc = null;
        JsonDocument? constraintsDoc = null;
        List<(string ColName, JsonDocument Doc)>? columnConstraints = null;

        try
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    break;
                }

                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    throw new JsonException($"Expected PropertyName in node '{uniqueId}', found {reader.TokenType}.");
                }

                if (reader.ValueTextEquals("name"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    name = reader.GetNullableString() ?? "";
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("alias"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.String)
                    {
                        alias = reader.GetString();
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("package_name"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.String)
                    {
                        packageName = reader.GetString();
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("version"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.String)
                    {
                        version = reader.GetString();
                    }
                    else if (reader.TokenType == JsonTokenType.Number)
                    {
                        version = reader.GetRawText();
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("database"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    database = reader.GetNullableString() ?? "";
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("schema"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    schema = reader.GetNullableString() ?? "";
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("description"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    description = reader.GetNullableString();
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("config"u8))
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

                            if (reader.TokenType != JsonTokenType.PropertyName)
                            {
                                throw new JsonException($"Expected PropertyName in config of '{uniqueId}', found {reader.TokenType}.");
                            }

                            if (reader.ValueTextEquals("materialized"u8))
                            {
                                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                                if (reader.TokenType == JsonTokenType.String)
                                {
                                    materialization = reader.GetString();
                                }
                                else if (reader.TokenType == JsonTokenType.Null)
                                {
                                    materialization = "table";
                                }
                                else
                                {
                                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                                }
                            }
                            else if (reader.ValueTextEquals("meta"u8))
                            {
                                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                                if (reader.TokenType == JsonTokenType.StartObject)
                                {
                                    configMetaDoc?.Dispose();
                                    configMetaDoc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
                                }
                                else
                                {
                                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                                }
                            }
                            else
                            {
                                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                                await reader.SkipValueAsync(ct).ConfigureAwait(false);
                            }
                        }
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("contract"u8))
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

                            if (reader.TokenType != JsonTokenType.PropertyName)
                            {
                                throw new JsonException($"Expected PropertyName in contract of '{uniqueId}', found {reader.TokenType}.");
                            }

                            var isEnforced = reader.ValueTextEquals("enforced"u8);
                            await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                            if (isEnforced)
                            {
                                contractEnforced = reader.TokenType == JsonTokenType.True;
                                if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                                {
                                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                                }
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
                else if (reader.ValueTextEquals("tags"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    tags = await reader.ReadStringArrayAsync(skipWhitespace: true, ct).ConfigureAwait(false);
                }
                else if (reader.ValueTextEquals("meta"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.StartObject)
                    {
                        metaDoc?.Dispose();
                        metaDoc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("constraints"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.StartArray)
                    {
                        constraintsDoc?.Dispose();
                        constraintsDoc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
                    }
                    else
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("columns"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    columnConstraints = await ReadColumnsObjectAsync(reader, columns, readConstraints: true, skipWhitespaceTags: true, ct).ConfigureAwait(false);
                }
                else if (reader.ValueTextEquals("depends_on"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    rawDependsOn = await ReadDependsOnNodesAsync(reader, ct).ConfigureAwait(false);
                }
                else
                {
                    // Skip unused properties (raw_code, compiled_code, raw_sql, compiled_sql, refs, sources, docs, etc.) directly on the stream.
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                }
            }

            resolver.RegisterNode(uniqueId, name, packageName, version);

            var physicalName = !string.IsNullOrWhiteSpace(alias) ? alias : name;
            var meta = ReadMetaDictionaryFromElement(metaDoc?.RootElement);

            var modelKeys = GetKeyBuilder(keyBuilders, uniqueId);
            var ownDependsOn = FilterEligibleDependsOn(rawDependsOn);

            if (constraintsDoc is not null)
            {
                var fkIndex = 0;
                foreach (var con in constraintsDoc.RootElement.EnumerateArray())
                {
                    CollectKeyConstraint(modelKeys, con, uniqueId, relations, columnName: null);
                    if (con.TryGetProperty("type", out var typeProp) &&
                        string.Equals(typeProp.GetString(), "foreign_key", StringComparison.OrdinalIgnoreCase))
                    {
                        var toRaw = ReadConstraintTarget(con);
                        var childCols = ReadKeyArray(con, "columns");
                        var parentCols = ReadKeyArray(con, "to_columns");
                        var toModel = ExtractModelName(toRaw);
                        var relName = RelationNameDefaults.ForParent(toModel);
                        if (childCols.Count == 0 && con.TryGetProperty("expression", out _))
                        {
                            relations.Skip(relName, name, toModel, "UNSUPPORTED_FORM");
                        }
                        else if (string.IsNullOrWhiteSpace(toRaw))
                        {
                            relations.Skip(relName, name, toModel, "MISSING_TARGET");
                        }
                        else
                        {
                            var sortKey = $"{uniqueId}\u00010\u0001{toRaw}\u0001{string.Join('\u0002', childCols)}\u0001{string.Join('\u0002', parentCols)}\u0001{fkIndex}";
                            var displayName = $"{uniqueId}:{relName}";
                            relations.TryEnqueuePending(
                                sortKey,
                                displayName,
                                ownDependsOn.Count,
                                () => new DbtPendingRelation(toRaw, null, ownDependsOn, parentCols, childCols, null, uniqueId, name));
                        }

                        fkIndex++;
                    }
                }
            }

            var columnLevelPrimaryKey = new List<string>();
            if (columnConstraints is not null)
            {
                var colFkIndex = 0;
                foreach (var (colName, colConsDoc) in columnConstraints)
                {
                    foreach (var con in colConsDoc.RootElement.EnumerateArray())
                    {
                        CollectKeyConstraint(modelKeys, con, uniqueId, relations, columnName: colName, columnLevelPrimaryKey);
                        if (con.TryGetProperty("type", out var typeProp) &&
                            string.Equals(typeProp.GetString(), "foreign_key", StringComparison.OrdinalIgnoreCase))
                        {
                            var toRaw = ReadConstraintTarget(con);
                            var toModel = ExtractModelName(toRaw);
                            var parentCols = new List<string>(1);
                            if (con.TryGetProperty("field", out var fP) && fP.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(fP.GetString()))
                            {
                                parentCols.Add(fP.GetString()!);
                            }
                            else
                            {
                                foreach (var tc in ReadKeyArray(con, "to_columns"))
                                {
                                    if (!string.IsNullOrWhiteSpace(tc)) { parentCols.Add(tc); break; }
                                }
                            }

                            var relName = RelationNameDefaults.ForParent(toModel);
                            if (string.IsNullOrWhiteSpace(toRaw))
                            {
                                relations.Skip(relName, name, toModel, "MISSING_TARGET");
                            }
                            else if (parentCols.Count == 0 && con.TryGetProperty("expression", out _))
                            {
                                relations.Skip(relName, name, toModel, "UNSUPPORTED_FORM");
                            }
                            else
                            {
                                var sortKey = $"{uniqueId}\u00011\u0001{colName}\u0001{toRaw}\u0001{string.Join('\u0002', parentCols)}\u0001{colFkIndex}";
                                var displayName = $"{uniqueId}.{colName}";
                                relations.TryEnqueuePending(
                                    sortKey,
                                    displayName,
                                    ownDependsOn.Count,
                                    () => new DbtPendingRelation(toRaw, null, ownDependsOn, parentCols, [colName], null, uniqueId, name));
                            }

                            colFkIndex++;
                        }
                    }
                }
            }

            if (columnLevelPrimaryKey.Count > 0)
            {
                modelKeys.AddPrimaryKey(columnLevelPrimaryKey, directions: null, uniqueId, relations);
            }

            JsonElement? configMetaElem = configMetaDoc?.RootElement;
            JsonElement? nodeMetaElem = metaDoc?.RootElement;
            CollectMetaIndexes(uniqueId, configMetaElem, nodeMetaElem, metaIndexBuilders, relations);

            var dependsOn = rawDependsOn.Count == 0
                ? (IReadOnlyList<string>)Array.Empty<string>()
                : rawDependsOn.Where(static s => !string.IsNullOrWhiteSpace(s)).ToList();

            var (modelSamples, modelSamplesExceeded) = nodeMetaElem is { } metaEl
                ? ExtractSyntheticSamplesCore(metaEl, columns.Keys)
                : (null, false);

            models.Add(new DbtModelDefinition(
                uniqueId,
                name,
                database,
                schema,
                materialization,
                description,
                tags,
                meta,
                columns,
                dependsOn,
                contractEnforced
            )
            {
                PhysicalName = physicalName,
                SyntheticSamples = modelSamples,
                SyntheticSamplesSizeExceeded = modelSamplesExceeded,
                GoldenQueries = DbtGoldenQueryMetaReader.Read(configMetaElem, nodeMetaElem, uniqueId, relations),
                PreviousUniqueIds = DbtPreviousUniqueIdsReader.Read(configMetaElem, nodeMetaElem, uniqueId, relations)
            });
        }
        finally
        {
            metaDoc?.Dispose();
            configMetaDoc?.Dispose();
            constraintsDoc?.Dispose();
            if (columnConstraints is not null)
            {
                foreach (var (_, doc) in columnConstraints)
                {
                    doc.Dispose();
                }
            }
        }
    }
}
