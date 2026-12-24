namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;
using YamlDotNet.RepresentationModel;

internal static partial class HttpApiSyncFileParser
{
    private static readonly HashSet<string> AllowedTableOverrideKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "pagination",
        "jsonRootPath",
        "completeResponse",
        "expectedRows",
        "fixedQuery",
        "queryNames",
        "description",
        "owner",
        "classification",
        "columns",
        "consent"
    };

    private static IReadOnlyDictionary<string, ParsedHttpApiTableOverride>? ParseTableOverrides(
        YamlMappingNode root,
        int index)
    {
        var tablesNode = GetOptionalMapping(root, "tables", index);
        if (tablesNode is null)
        {
            return null;
        }

        if (tablesNode.Children.Count == 0)
        {
            return null;
        }

        var result = new Dictionary<string, ParsedHttpApiTableOverride>(StringComparer.OrdinalIgnoreCase);
        foreach (var (keyNode, valueNode) in tablesNode.Children)
        {
            var rawTableName = (keyNode as YamlScalarNode)?.Value?.Trim();
            if (string.IsNullOrWhiteSpace(rawTableName))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    index,
                    "Table key inside 'tables' must be a non-empty string.");
            }

            if (result.ContainsKey(rawTableName))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    index,
                    $"Duplicate table configuration '{rawTableName}' inside 'tables'.");
            }

            if (valueNode is not YamlMappingNode tableMapping)
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    index,
                    $"tables.{rawTableName} must be a mapping.");
            }

            RejectUnknownKeys(tableMapping, AllowedTableOverrideKeys, index);

            var rawJsonRootPath = ReadOptionalString(tableMapping, "jsonRootPath", index);
            string? jsonRootPath = null;
            if (rawJsonRootPath is not null)
            {
                var trimmedPath = rawJsonRootPath.Trim();
                if (!HttpEndpointConfigRules.TryValidateJsonRootPath(trimmedPath, out jsonRootPath, out var pathError))
                {
                    throw new HttpApiSyncRejectedException(
                        HttpApiSyncReasons.FieldInvalid,
                        index,
                        $"Invalid tables.{rawTableName}.jsonRootPath: {pathError}");
                }
            }

            var paginationNode = GetOptionalMapping(tableMapping, "pagination", index);
            var pagination = paginationNode is null
                ? null
                : ParsePaginationNode(paginationNode, $"tables.{rawTableName}.pagination", index, requireStrategy: true);

            var completeResponse = ReadOptionalBool(tableMapping, "completeResponse", index);
            var expectedRows = ReadOptionalInt(tableMapping, "expectedRows", index);
            if (expectedRows is { } rows && (rows < HttpEndpointConfigRules.MinStagedRows || rows > HttpEndpointConfigRules.MaxStagedRows))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    index,
                    $"tables.{rawTableName}.expectedRows must be between {HttpEndpointConfigRules.MinStagedRows} and {HttpEndpointConfigRules.MaxStagedRows}.");
            }

            var fixedQuery = ParseStringMap(tableMapping, "fixedQuery", rawTableName, index, HttpEndpointParameterRules.MaxFixedParameters, static (key, value) =>
                HttpEndpointParameterOverrides.TryValidateFixed(key, value, out var error) ? null : error);
            var queryNames = ParseStringMap(tableMapping, "queryNames", rawTableName, index, maxEntries: 64, static (key, value) =>
                HttpEndpointParameterOverrides.TryValidateQueryName(key, value, out var error) ? null : error);

            var governance = ParseTableGovernance(tableMapping, rawTableName, index);
            result.Add(rawTableName, new ParsedHttpApiTableOverride(pagination, jsonRootPath, completeResponse, expectedRows, fixedQuery, queryNames, governance));
        }

        return result;
    }

    /// <summary>
    /// Reads <c>tables.&lt;t&gt;.&lt;key&gt;</c> as a map of scalar strings; every entry is validated by <paramref name="validate"/>
    /// (null = valid). The detail names the table and the entry key, never the value (#1924).
    /// </summary>
    private static Dictionary<string, string>? ParseStringMap(
        YamlMappingNode tableMapping,
        string key,
        string tableName,
        int index,
        int maxEntries,
        Func<string, string, string?> validate)
    {
        var node = GetOptionalMapping(tableMapping, key, index);
        if (node is null)
        {
            return null;
        }

        if (node.Children.Count > maxEntries)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.{key} has more than {maxEntries} entries.");
        }

        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (entryKey, entryValue) in node.Children)
        {
            var name = (entryKey as YamlScalarNode)?.Value?.Trim();
            var value = (entryValue as YamlScalarNode)?.Value;
            var label = OpenApiOperationParameterReader.SanitizeParameterLabel(name);
            if (string.IsNullOrEmpty(name) || value is null)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.{key}.{label} must be a scalar.");
            }

            var error = validate(name, value);
            if (error is not null || !result.TryAdd(name, value))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    index,
                    $"tables.{tableName}.{key}.{label} is invalid: {error ?? "duplicate entry"}.");
            }
        }

        return result.Count > 0 ? result : null;
    }

    private static HttpPaginationConfig ParsePaginationNode(
        YamlMappingNode node,
        string sectionLabel,
        int index,
        bool requireStrategy)
    {
        RejectUnknownKeys(node, AllowedPaginationKeys, index);

        var strategyRaw = ReadOptionalString(node, "strategy", index)?.Trim();
        var strategy = HttpPaginationStrategy.None;
        if (!string.IsNullOrWhiteSpace(strategyRaw))
        {
            if (!HttpEndpointConfigRules.TryParseStrategy(strategyRaw, out strategy))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    index,
                    $"Invalid {sectionLabel}.strategy.");
            }
        }
        else if (requireStrategy)
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.FieldInvalid,
                index,
                $"{sectionLabel}.strategy is required.");
        }

        var defaultPageSize = ReadOptionalInt(node, "defaultPageSize", index) ?? 100;
        var maxPages = ReadOptionalInt(node, "maxPages", index) ?? 50;
        var maxStagedRows = ReadOptionalInt(node, "maxStagedRows", index) ?? 100_000;
        var maxStagedBytes = ReadOptionalLong(node, "maxStagedBytes", index) ?? 52_428_800L;

        if (!HttpEndpointConfigRules.AreLimitsInRange(defaultPageSize, maxPages, maxStagedRows, maxStagedBytes))
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.FieldInvalid,
                index,
                $"{sectionLabel} limits are out of range.");
        }

        var rawPageParam = ReadOptionalString(node, "pageParamName", index)?.Trim();
        var rawSizeParam = ReadOptionalString(node, "sizeParamName", index)?.Trim();
        var rawCursorPath = ReadOptionalString(node, "nextCursorJsonPath", index)?.Trim();
        var rawNextLinkPath = ReadOptionalString(node, "nextLinkJsonPath", index)?.Trim();

        if (!HttpEndpointConfigRules.TryValidateQueryParamName(rawPageParam, $"{sectionLabel}.pageParamName", out var validPageParam, out var paramErr) ||
            !HttpEndpointConfigRules.TryValidateQueryParamName(rawSizeParam, $"{sectionLabel}.sizeParamName", out var validSizeParam, out paramErr) ||
            !HttpEndpointConfigRules.TryValidateJsonFieldPath(rawCursorPath, $"{sectionLabel}.nextCursorJsonPath", out var validCursorPath, out paramErr) ||
            !HttpEndpointConfigRules.TryValidateJsonFieldPath(rawNextLinkPath, $"{sectionLabel}.nextLinkJsonPath", out var validNextLinkPath, out paramErr))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, paramErr!);
        }

        var zeroIndexed = ReadOptionalBool(node, "zeroIndexedPage", index) ?? false;
        var enforceSameHost = ReadOptionalBool(node, "enforceSameHost", index) ?? true;
        if (!enforceSameHost)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{sectionLabel}.enforceSameHost must remain true.");
        }

        var (effectivePageParam, effectiveSizeParam) = HttpEndpointConfigRules.ResolveParamNamesForStrategy(
            strategy,
            validPageParam,
            validSizeParam);

        return new HttpPaginationConfig(
            Strategy: strategy,
            PageParamName: effectivePageParam,
            SizeParamName: effectiveSizeParam,
            ZeroIndexedPage: zeroIndexed,
            DefaultPageSize: defaultPageSize,
            MaxPages: maxPages,
            NextCursorJsonPath: validCursorPath,
            NextLinkJsonPath: validNextLinkPath,
            EnforceSameHost: enforceSameHost,
            MaxStagedRows: maxStagedRows,
            MaxStagedBytes: maxStagedBytes);
    }
}
