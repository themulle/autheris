namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public static partial class DbtArtifactStreamingParser
{
    private static async Task ReadSourceNodeAsync(
        DbtManifestStreamReader reader,
        string uniqueId,
        DbtManifestReferenceResolver resolver,
        RelationCollector relations,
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
        string? identifier = null;
        string? packageName = null;
        string database = "";
        string schema = "";
        string? description = null;
        IReadOnlyList<string> tags = Array.Empty<string>();
        Dictionary<string, DbtColumnDefinition> columns = new(StringComparer.OrdinalIgnoreCase);

        JsonDocument? metaDoc = null;
        JsonDocument? configMetaDoc = null;
        JsonDocument? configSourceMetaDoc = null;
        JsonDocument? sourceNameDoc = null;
        JsonDocument? sourceDescriptionDoc = null;
        JsonDocument? sourceMetaDoc = null;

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
                    throw new JsonException($"Expected PropertyName in source '{uniqueId}', found {reader.TokenType}.");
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
                else if (reader.ValueTextEquals("identifier"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.String)
                    {
                        identifier = reader.GetString();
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
                else if (reader.ValueTextEquals("columns"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    _ = await ReadColumnsObjectAsync(reader, columns, readConstraints: false, skipWhitespaceTags: false, ct).ConfigureAwait(false);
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
                                throw new JsonException($"Expected PropertyName in source config of '{uniqueId}', found {reader.TokenType}.");
                            }

                            if (reader.ValueTextEquals("source_meta"u8))
                            {
                                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                                if (reader.TokenType != JsonTokenType.Null)
                                {
                                    configSourceMetaDoc?.Dispose();
                                    configSourceMetaDoc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
                                }
                            }
                            else if (reader.ValueTextEquals("meta"u8))
                            {
                                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                                if (reader.TokenType != JsonTokenType.Null)
                                {
                                    configMetaDoc?.Dispose();
                                    configMetaDoc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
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
                else if (reader.ValueTextEquals("source_name"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType != JsonTokenType.Null)
                    {
                        sourceNameDoc?.Dispose();
                        sourceNameDoc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("source_description"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType != JsonTokenType.Null)
                    {
                        sourceDescriptionDoc?.Dispose();
                        sourceDescriptionDoc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("source_meta"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType != JsonTokenType.Null)
                    {
                        sourceMetaDoc?.Dispose();
                        sourceMetaDoc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
                    }
                }
                else
                {
                    // Skip unused source properties (freshness, quoting, loader, unrendered_config, fqn, path, etc.).
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    await reader.SkipValueAsync(ct).ConfigureAwait(false);
                }
            }

            var physicalName = !string.IsNullOrWhiteSpace(identifier) ? identifier : name;
            var meta = ReadMetaDictionaryFromElement(metaDoc?.RootElement);

            JsonElement? configMetaElem = configMetaDoc?.RootElement is { ValueKind: JsonValueKind.Object } cm ? cm : null;
            JsonElement? nodeMetaElem = metaDoc?.RootElement;
            CollectMetaIndexes(uniqueId, configMetaElem, nodeMetaElem, metaIndexBuilders, relations);

            var sourceInfo = DbtSourceMetadataReader.Read(
                sourceNameDoc?.RootElement,
                sourceDescriptionDoc?.RootElement,
                sourceMetaDoc?.RootElement,
                configSourceMetaDoc?.RootElement,
                configMetaDoc?.RootElement,
                uniqueId,
                relations);

            resolver.RegisterSource(uniqueId, sourceInfo.SourceName ?? "", name, packageName);

            var (srcSamples, srcSamplesExceeded) = nodeMetaElem is { } metaEl
                ? ExtractSyntheticSamplesCore(metaEl, columns.Keys)
                : (null, false);

            models.Add(new DbtModelDefinition(
                uniqueId,
                name,
                database,
                schema,
                "source",
                description,
                tags,
                meta,
                columns,
                Array.Empty<string>(),
                false
            )
            {
                PhysicalName = physicalName,
                SyntheticSamples = srcSamples,
                SyntheticSamplesSizeExceeded = srcSamplesExceeded,
                GoldenQueries = DbtGoldenQueryMetaReader.Read(configMetaElem, nodeMetaElem, uniqueId, relations),
                PreviousUniqueIds = DbtPreviousUniqueIdsReader.Read(configMetaElem, nodeMetaElem, uniqueId, relations),
                SourceName = sourceInfo.SourceName,
                SourceDescription = sourceInfo.SourceDescription,
                SourceMeta = sourceInfo.SourceMeta
            });
        }
        finally
        {
            metaDoc?.Dispose();
            configMetaDoc?.Dispose();
            configSourceMetaDoc?.Dispose();
            sourceNameDoc?.Dispose();
            sourceDescriptionDoc?.Dispose();
            sourceMetaDoc?.Dispose();
        }
    }

    private static async Task<List<(string ColName, JsonDocument Doc)>?> ReadColumnsObjectAsync(
        DbtManifestStreamReader reader,
        Dictionary<string, DbtColumnDefinition> columns,
        bool readConstraints,
        bool skipWhitespaceTags,
        CancellationToken ct)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            await reader.SkipValueAsync(ct).ConfigureAwait(false);
            return null;
        }

        List<(string ColName, JsonDocument Doc)>? columnConstraints = null;
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                return columnConstraints;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException($"Expected column PropertyName, found {reader.TokenType}.");
            }

            var colName = reader.GetString();
            await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
            if (reader.TokenType != JsonTokenType.StartObject)
            {
                await reader.SkipValueAsync(ct).ConfigureAwait(false);
                continue;
            }

            string? colType = null;
            string? colDesc = null;
            IReadOnlyList<string> colTags = Array.Empty<string>();
            IReadOnlyDictionary<string, string> colMeta = DbtManifestStreamReader.EmptyStringDictionary;

            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    break;
                }

                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    throw new JsonException($"Expected PropertyName in column '{colName}', found {reader.TokenType}.");
                }

                if (reader.ValueTextEquals("data_type"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    colType = reader.GetNullableString();
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("description"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    colDesc = reader.GetNullableString();
                    if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                    {
                        await reader.SkipValueAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (reader.ValueTextEquals("tags"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    colTags = await reader.ReadStringArrayAsync(skipWhitespace: skipWhitespaceTags, ct).ConfigureAwait(false);
                }
                else if (reader.ValueTextEquals("meta"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    colMeta = await reader.ReadMetaDictionaryAsync(ct).ConfigureAwait(false);
                }
                else if (readConstraints && reader.ValueTextEquals("constraints"u8))
                {
                    await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                    if (reader.TokenType == JsonTokenType.StartArray)
                    {
                        var doc = await reader.ReadSubtreeDocumentAsync(ct).ConfigureAwait(false);
                        columnConstraints ??= new List<(string, JsonDocument)>();
                        columnConstraints.Add((colName, doc));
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

            columns[colName] = new DbtColumnDefinition(colName, colType, colDesc, colTags, colMeta);
        }

        throw new JsonException("Unexpected end of JSON stream while reading columns object.");
    }

    private static async Task<IReadOnlyList<string>> ReadDependsOnNodesAsync(DbtManifestStreamReader reader, CancellationToken ct)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            await reader.SkipValueAsync(ct).ConfigureAwait(false);
            return Array.Empty<string>();
        }

        IReadOnlyList<string> nodes = Array.Empty<string>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                return nodes;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException($"Expected PropertyName in depends_on object, found {reader.TokenType}.");
            }

            var isNodes = reader.ValueTextEquals("nodes"u8);
            await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
            if (isNodes && reader.TokenType == JsonTokenType.StartArray)
            {
                nodes = await reader.ReadStringArrayAsync(skipWhitespace: false, ct).ConfigureAwait(false);
            }
            else
            {
                await reader.SkipValueAsync(ct).ConfigureAwait(false);
            }
        }

        throw new JsonException("Unexpected end of JSON stream while reading depends_on object.");
    }

    private static IReadOnlyDictionary<string, string> ReadMetaDictionaryFromElement(JsonElement? metaElem)
    {
        if (metaElem is not { ValueKind: JsonValueKind.Object } elem)
        {
            return DbtManifestStreamReader.EmptyStringDictionary;
        }

        Dictionary<string, string>? meta = null;
        foreach (var m in elem.EnumerateObject())
        {
            meta ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            meta[m.Name] = JsonValueText.From(m.Value);
        }

        return meta ?? DbtManifestStreamReader.EmptyStringDictionary;
    }

    private static async ValueTask ReadNextRequiredAsync(DbtManifestStreamReader reader, CancellationToken ct)
    {
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            throw new JsonException("Unexpected end of JSON stream.");
        }
    }
}
