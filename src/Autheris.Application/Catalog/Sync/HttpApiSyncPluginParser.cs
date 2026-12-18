namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Globalization;
using Autheris.Application.Plugins;
using Autheris.Domain.Model;
using YamlDotNet.RepresentationModel;

/// <summary>
/// #1930: <c>kind: plugin</c> declarations in <c>*.api.yaml</c>. A plugin file declares HTTP plugin tables (plugin name, columns, keys,
/// operation arguments, expected rows) and has no OpenAPI specification, base URL, authentication or secret reference. The YAML
/// hardening of HTTP declarations applies unchanged; whether the plugin is loaded is checked by the sync service on plan and apply.
/// </summary>
internal static class HttpApiSyncPluginParser
{
    internal const string PluginKind = "plugin";
    internal const string HttpKind = "http";

    /// <summary>#1935: non-secret plugin settings (root and per table; table keys override root keys).</summary>
    internal const string SettingsKey = "settings";

    /// <summary>#1935: named secret references (root and per table) into <c>datasource:{domain}:_plugin:{sourceName}:</c>.</summary>
    internal const string SecretsKey = "secrets";

    private static readonly HashSet<string> AllowedPluginRootKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "kind",
        "sourceName",
        "domain",
        "schema",
        "plugin",
        "tags",
        "tables",
        "removeAll",
        SettingsKey,
        SecretsKey
    };

    private static readonly HashSet<string> AllowedPluginTableKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "plugin",
        "description",
        "columns",
        "arguments",
        "primaryKey",
        "expectedRows",
        "maxConcurrentCalls",
        "timeoutSeconds",
        "owner",
        "classification",
        "consent",
        SettingsKey,
        SecretsKey
    };

    private static readonly HashSet<string> AllowedPluginColumnKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "name",
        "type",
        "description",
        "sensitive",
        "classification",
        "pii",
        "maskingRule"
    };

    private static readonly HashSet<string> AllowedPluginArgumentKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "name",
        "type",
        "required",
        "array",
        "description"
    };

    /// <summary>
    /// Parses <paramref name="content"/> when it is a <c>kind: plugin</c> declaration; false for an HTTP declaration (no <c>kind</c> or
    /// <c>kind: http</c>), which the caller parses with its OpenAPI specification. Any other kind is rejected.
    /// </summary>
    internal static bool TryParsePluginMetadata(string content, int index, out ParsedHttpApiEntry? entry)
    {
        entry = null;
        HttpApiSyncFileParser.ScanYaml(content, index, HttpApiSyncFileParser.MaxApiYamlDepth);
        var root = HttpApiSyncFileParser.LoadYamlMapping(content, index);
        var kind = HttpApiSyncFileParser.ReadOptionalString(root, "kind", index)?.Trim();
        if (kind is null || string.Equals(kind, HttpKind, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.Equals(kind, PluginKind, StringComparison.OrdinalIgnoreCase))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, "kind must be 'http' or 'plugin'.");
        }

        // Fail-closed: plaintext secret keys, and any transport key (baseUrl, auth, oauth2, secretRef, pagination), are refused. The names
        // under `secrets` are exempt from the key scan: their values must be references into the plugin namespace (#1935).
        HttpApiSyncFileParser.RejectPlaintextSecretKeys(root, index, opaqueKey: SecretsKey);
        HttpApiSyncFileParser.RejectUnknownKeys(root, AllowedPluginRootKeys, index);

        var (sourceName, domain, schema) = HttpApiSyncFileParser.ParseScope(root, index);
        var defaultPlugin = HttpApiSyncFileParser.ReadOptionalString(root, "plugin", index)?.Trim();
        var tags = HttpApiSyncFileParser.ParseTags(root, index);
        var removeAll = HttpApiSyncFileParser.ReadOptionalBool(root, "removeAll", index) ?? false;
        var sourceLevel = new PluginSourceLevel(
            ReadScalarMap(root, SettingsKey, SettingsKey, index),
            ReadScalarMap(root, SecretsKey, SecretsKey, index));
        var tables = ParsePluginTables(root, defaultPlugin, sourceLevel, index);

        entry = new ParsedHttpApiEntry(
            MetadataFileIndex: index,
            OpenApiFileIndex: index,
            SourceName: sourceName,
            Domain: domain,
            Schema: schema,
            BaseUrl: string.Empty,
            Auth: new ParsedHttpApiAuth(HttpAuthMode.None, null, null, null),
            Tags: tags,
            DefaultPagination: null,
            OpenApiJson: string.Empty,
            RemoveAll: removeAll,
            PluginTables: tables);
        return true;
    }

    private sealed record PluginSourceLevel(Dictionary<string, string?>? Settings, Dictionary<string, string?>? Secrets);

    private static List<ParsedPluginTable> ParsePluginTables(YamlMappingNode root, string? defaultPlugin, PluginSourceLevel sourceLevel, int index)
    {
        var tables = new List<ParsedPluginTable>();
        var tablesNode = HttpApiSyncFileParser.GetOptionalMapping(root, "tables", index);
        if (tablesNode is null)
        {
            return tables;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (keyNode, valueNode) in tablesNode.Children)
        {
            var rawName = (keyNode as YamlScalarNode)?.Value?.Trim();
            var tableName = rawName?.ToLowerInvariant();
            if (!HttpApiSyncFileParser.IsValidTableName(tableName))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.TableNameInvalid,
                    index,
                    $"Plugin table '{HttpApiSyncFileParser.SanitizeSchemaKeyForDetail(rawName ?? string.Empty)}' has an invalid name; table names must match ^[a-z][a-z0-9_]{{0,62}}$.");
            }

            if (!seen.Add(tableName!))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.DuplicateEndpoint, index, $"Plugin table '{tableName}' is declared twice.");
            }

            if (valueNode is not YamlMappingNode table)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName} must be a mapping.");
            }

            tables.Add(ParsePluginTable(tableName!, table, defaultPlugin, sourceLevel, index));
        }

        return tables;
    }

    private static ParsedPluginTable ParsePluginTable(string tableName, YamlMappingNode table, string? defaultPlugin, PluginSourceLevel sourceLevel, int index)
    {
        HttpApiSyncFileParser.RejectUnknownKeys(table, AllowedPluginTableKeys, index);
        var plugin = HttpApiSyncFileParser.ReadOptionalString(table, "plugin", index)?.Trim() ?? defaultPlugin;
        if (string.IsNullOrWhiteSpace(plugin))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.plugin (or the root plugin) is required.");
        }

        var description = HttpApiSyncFileParser.ReadOptionalString(table, "description", index)?.Trim();
        if (description is { Length: > PluginTableDefinition.MaxDescriptionLength })
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.description is too long.");
        }

        var columns = new List<PluginTableColumnSpec>();
        var governedColumns = new Dictionary<string, ParsedColumnGovernance>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in ReadMappingSequence(table, "columns", tableName, index, AllowedPluginColumnKeys))
        {
            HttpApiSyncGovernanceDeclarations.CollectPluginColumn(column, tableName, index, governedColumns);
            columns.Add(new PluginTableColumnSpec(
                HttpApiSyncFileParser.ReadOptionalString(column, "name", index) ?? string.Empty,
                HttpApiSyncFileParser.ReadOptionalString(column, "type", index) ?? string.Empty,
                HttpApiSyncFileParser.ReadOptionalString(column, "description", index),
                HttpApiSyncFileParser.ReadOptionalBool(column, "sensitive", index) ?? false));
        }

        var arguments = new List<PluginTableArgumentSpec>();
        foreach (var argument in ReadMappingSequence(table, "arguments", tableName, index, AllowedPluginArgumentKeys))
        {
            arguments.Add(new PluginTableArgumentSpec(
                HttpApiSyncFileParser.ReadOptionalString(argument, "name", index) ?? string.Empty,
                HttpApiSyncFileParser.ReadOptionalString(argument, "type", index) ?? "string",
                HttpApiSyncFileParser.ReadOptionalBool(argument, "required", index) ?? false,
                HttpApiSyncFileParser.ReadOptionalBool(argument, "array", index) ?? false,
                HttpApiSyncFileParser.ReadOptionalString(argument, "description", index)));
        }

        var spec = new PluginTableSpec(
            plugin,
            columns,
            arguments,
            ReadScalarSequence(table, "primaryKey", tableName, index) ?? [],
            HttpApiSyncFileParser.ReadOptionalInt(table, "expectedRows", index),
            HttpApiSyncFileParser.ReadOptionalInt(table, "maxConcurrentCalls", index),
            HttpApiSyncFileParser.ReadOptionalInt(table, "timeoutSeconds", index))
        {
            Settings = PluginTableConfiguration.Merge(sourceLevel.Settings, ReadScalarMap(table, SettingsKey, $"tables.{tableName}.{SettingsKey}", index)),
            Secrets = PluginTableConfiguration.Merge(sourceLevel.Secrets, ReadScalarMap(table, SecretsKey, $"tables.{tableName}.{SecretsKey}", index))
        };
        var governance = HttpApiSyncGovernanceDeclarations.BuildPluginGovernance(HttpApiSyncFileParser.ParseTableGovernance(table, tableName, index, pluginTable: true), governedColumns);
        return new ParsedPluginTable(tableName, string.IsNullOrEmpty(description) ? null : description, spec, governance);
    }

    /// <summary>
    /// A mapping of scalar values (<c>settings</c>, <c>secrets</c>); null when absent. Keys must be unique (case-insensitive); values are taken
    /// as written (YAML scalars stay text). Messages name the path and keys, never values.
    /// </summary>
    private static Dictionary<string, string?>? ReadScalarMap(YamlMappingNode map, string key, string path, int index)
    {
        if (!HttpApiSyncFileParser.TryGetChild(map, key, out var node) || node is YamlScalarNode { Value: null or "" })
        {
            return null;
        }

        if (node is not YamlMappingNode mapping)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{path} must be a mapping of scalar values.");
        }

        var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (keyNode, valueNode) in mapping.Children)
        {
            var name = (keyNode as YamlScalarNode)?.Value?.Trim();
            if (!PluginTableConfiguration.IsValidKey(name))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{path} keys must match ^[A-Za-z][A-Za-z0-9_.-]{{0,63}}$.");
            }

            if (valueNode is not YamlScalarNode scalar)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{path}.{name} must be a scalar value.");
            }

            if (!result.TryAdd(name!, scalar.Value ?? string.Empty))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{path}.{name} is declared twice.");
            }
        }

        return result;
    }

    private static List<YamlMappingNode> ReadMappingSequence(
        YamlMappingNode table,
        string key,
        string tableName,
        int index,
        HashSet<string> allowedKeys)
    {
        var result = new List<YamlMappingNode>();
        if (!HttpApiSyncFileParser.TryGetChild(table, key, out var node) || node is YamlScalarNode { Value: null or "" })
        {
            return result;
        }

        if (node is not YamlSequenceNode sequence)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.{key} must be a sequence.");
        }

        for (int i = 0; i < sequence.Children.Count; i++)
        {
            if (sequence.Children[i] is not YamlMappingNode item)
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    index,
                    $"tables.{tableName}.{key}[{i.ToString(CultureInfo.InvariantCulture)}] must be a mapping.");
            }

            HttpApiSyncFileParser.RejectUnknownKeys(item, allowedKeys, index);
            result.Add(item);
        }

        return result;
    }

    private static List<string>? ReadScalarSequence(YamlMappingNode table, string key, string tableName, int index)
    {
        if (!HttpApiSyncFileParser.TryGetChild(table, key, out var node) || node is YamlScalarNode { Value: null or "" })
        {
            return null;
        }

        if (node is not YamlSequenceNode sequence)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.{key} must be a sequence of column names.");
        }

        var result = new List<string>(sequence.Children.Count);
        foreach (var child in sequence.Children)
        {
            if (child is not YamlScalarNode { Value: { } value } || string.IsNullOrWhiteSpace(value))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.{key} must be a sequence of column names.");
            }

            result.Add(value.Trim());
        }

        return result;
    }
}
