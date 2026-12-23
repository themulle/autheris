namespace Autheris.Application.OData.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.OData.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;

/// <summary>
/// Dynamic OpenAPI 3.1 specification generator engine for OData v4 endpoints (F-).
/// </summary>
public sealed class DynamicOpenApiGenerator : IDynamicOpenApiGenerator
{
    private readonly ITableMetadataRepository _metadataRepo;
    private readonly ILogger<DynamicOpenApiGenerator> _logger;
    private readonly OpenApiDocumentOptions _options;
    private readonly Microsoft.Extensions.Caching.Memory.IMemoryCache? _memoryCache;
    private readonly Autheris.Application.Catalog.ICatalogVersionProvider? _versionProvider;
    private readonly Autheris.Application.DataSources.IDataSourceOptionsResolver? _transportResolver;

    public DynamicOpenApiGenerator(
        ITableMetadataRepository metadataRepo,
        ILogger<DynamicOpenApiGenerator> logger,
        OpenApiDocumentOptions? options = null,
        Microsoft.Extensions.Caching.Memory.IMemoryCache? memoryCache = null,
        Autheris.Application.Catalog.ICatalogVersionProvider? versionProvider = null,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? transportResolver = null)
    {
        _transportResolver = transportResolver;
        _metadataRepo = metadataRepo ?? throw new ArgumentNullException(nameof(metadataRepo));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _options = options ?? new OpenApiDocumentOptions();
        _memoryCache = memoryCache;
        _versionProvider = versionProvider;
    }

    /// <summary>
    /// Issue #447 the OpenAPI documents describe the OData surface, so a table whose source does not allow OData is
    /// left out before any document or cache key is built (the index hash and the documents are derived from the filtered list).
    /// Tables and columns that are hidden from discovery are left out the same way.
    /// </summary>
    private async Task<IReadOnlyList<TableMetadata>> GetOpenApiTablesAsync(CancellationToken ct)
    {
        var all = await CatalogTablePageReader.ReadAllAsync(
            _metadataRepo,
            new CatalogTableQuery(IncludeInactive: false),
            static t => t.Table.IsActive && !t.Table.DiscoveryHidden,
            ct: ct).ConfigureAwait(false);
        var visible = Autheris.Application.DataSources.TransportDiscoveryFilter.Apply(
            _transportResolver, Autheris.Domain.Options.DataSources.DataSourceTransportFlags.OData, all);

        // A column hidden from discovery is not part of any document either.
        return visible
            .Select(static t => t.Columns.Any(static c => c.DiscoveryHidden)
                ? t with { Columns = t.Columns.Where(static c => !c.DiscoveryHidden).ToList() }
                : t)
            .ToList();
    }

    public async Task<string> GenerateOpenApiJsonAsync(string? domainScope = null, bool modular = false, CancellationToken ct = default)
    {
        var rootNode = await BuildOpenApiNodeAsync(domainScope, modular, ct).ConfigureAwait(false);
        return rootNode.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    public async Task<string> GenerateOpenApiYamlAsync(string? domainScope = null, bool modular = false, CancellationToken ct = default)
    {
        var rootNode = await BuildOpenApiNodeAsync(domainScope, modular, ct).ConfigureAwait(false);
        var sb = new StringBuilder();
        ConvertJsonNodeToYaml(rootNode, sb, indentLevel: 0);
        return sb.ToString();
    }

    public async Task<string?> GenerateEntitySchemaJsonAsync(TableIdentifier tableId, CancellationToken ct = default)
    {
        var allTables = await GetOpenApiTablesAsync(ct).ConfigureAwait(false);
        var table = allTables.FirstOrDefault(t =>
            string.Equals(t.Identifier.Domain, tableId.Domain, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(t.Identifier.Schema, tableId.Schema, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(t.Identifier.TableName, tableId.TableName, StringComparison.OrdinalIgnoreCase));

        if (table == null)
        {
            return null;
        }

        var schemaNode = BuildEntitySchemaNode(table);
        schemaNode["$schema"] = "https://json-schema.org/draft/2020-12/schema";
        schemaNode["title"] = FormatSchemaName(table.Identifier);
        return schemaNode.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    public async Task<OpenApiIndexDocument> GetIndexDocumentAsync(string? baseUrl = null, CancellationToken ct = default)
    {
        var allTables = await GetOpenApiTablesAsync(ct).ConfigureAwait(false);
        var structureVersion = _versionProvider != null ? (await _versionProvider.GetCatalogVersionAsync(ct).ConfigureAwait(false)).StructureVersion : 1;
        var visibilityHash = Autheris.Application.Catalog.Search.CatalogVisibleBitSet.ComputeSha256(allTables.Select(t => t.Identifier));
        var cacheScope = "catalog";
        var cacheKey = $"openapi:index:{cacheScope}:s{structureVersion}:{visibilityHash}:{baseUrl ?? ""}";

        if (_memoryCache != null && _memoryCache.TryGetValue(cacheKey, out OpenApiIndexDocument? cached) && cached != null)
        {
            return cached;
        }

        var serverPrefix = _options.ServerUrl.Trim('/');
        var root = string.IsNullOrWhiteSpace(baseUrl)
            ? (string.IsNullOrEmpty(serverPrefix) ? "" : "/" + serverPrefix)
            : (string.IsNullOrEmpty(serverPrefix) ? baseUrl.TrimEnd('/') : $"{baseUrl.TrimEnd('/')}/{serverPrefix}");

        var domainGroups = allTables
            .GroupBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key)
            .ToList();

        var summaries = new List<OpenApiDomainSummary>();
        var apis = new List<OpenApiApiEntry>
        {
            new("All Domains (Monolithic)", $"{root}/$openapi"),
            new("All Domains (Modular $ref)", $"{root}/$openapi?mode=modular"),
            new("Declarative SQL Endpoints", "/api/v1/queries/openapi.json")
        };

        if (_options.IncludeStoredProcedureSpec)
        {
            apis.Add(new("Stored Procedures", "/api/v1/procedures/openapi.json"));
        }

        if (_options.IncludeWebSqlSpec)
        {
            apis.Add(new("WebSQL (ad-hoc SQL)", "/api/v1/sql/openapi.json"));
        }

        foreach (var group in domainGroups)
        {
            var domain = group.Key;
            var tableNames = group.Select(t => t.Identifier.TableName).OrderBy(n => n).ToList();
            var domainQuery = Uri.EscapeDataString(domain);
            var jsonUrl = $"{root}/$openapi?domain={domainQuery}";
            var yamlUrl = $"{root}/$openapi?domain={domainQuery}&format=yaml";

            summaries.Add(new OpenApiDomainSummary(
                Domain: domain,
                TableCount: group.Count(),
                JsonUrl: jsonUrl,
                YamlUrl: yamlUrl,
                Tables: tableNames
            ));

            var displayName = char.ToUpperInvariant(domain[0]) + (domain.Length > 1 ? domain[1..] : "");
            apis.Add(new OpenApiApiEntry(
                Name: $"{displayName} Domain ({group.Count()} tables)",
                Url: jsonUrl,
                Domain: domain
            ));
        }

        var doc = new OpenApiIndexDocument(
            TotalDomains: domainGroups.Count,
            TotalTables: allTables.Count,
            Domains: summaries,
            Apis: apis
        );

        if (_memoryCache != null)
        {
            _memoryCache.Set(cacheKey, doc, new Microsoft.Extensions.Caching.Memory.MemoryCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromHours(1),
                Size = 1024L + domainGroups.Count * 256L
            });
        }

        return doc;
    }

    private async Task<JsonObject> BuildOpenApiNodeAsync(string? domainScope, bool modular, CancellationToken ct)
    {
        var allTables = await GetOpenApiTablesAsync(ct).ConfigureAwait(false);

        IEnumerable<TableMetadata> tables = allTables;
        if (!string.IsNullOrWhiteSpace(domainScope))
        {
            tables = tables.Where(t => string.Equals(t.Identifier.Domain, domainScope, StringComparison.OrdinalIgnoreCase));
        }

        var tableList = tables.OrderBy(t => t.Identifier.Domain).ThenBy(t => t.Identifier.TableName).ToList();

        var root = new JsonObject
        {
            ["openapi"] = "3.1.0",
            ["info"] = new JsonObject
            {
                ["title"] = !string.IsNullOrWhiteSpace(domainScope) ? $"{_options.Title} - {domainScope.ToUpperInvariant()}" : _options.Title,
                ["version"] = _options.Version,
                ["description"] = _options.Description
            },
            ["servers"] = new JsonArray
            {
                new JsonObject
                {
                    ["url"] = _options.ServerUrl,
                    ["description"] = "Autheris OData v4 Service Root"
                }
            }
        };

        var paths = new JsonObject();
        var schemas = new JsonObject();

        foreach (var table in tableList)
        {
            var domain = table.Identifier.Domain;
            var schema = table.Identifier.Schema;
            var tableName = table.Identifier.TableName;
            var pathKey = $"/{domain}/{schema}/{tableName}";
            var schemaName = FormatSchemaName(table.Identifier);
            var remoteRefUrl = $"{_options.ServerUrl.TrimEnd('/')}/$openapi?domain={Uri.EscapeDataString(domain)}&schema={Uri.EscapeDataString(schema)}&table={Uri.EscapeDataString(tableName)}";

            if (modular)
            {
                schemas[schemaName] = new JsonObject
                {
                    ["$ref"] = remoteRefUrl
                };
            }
            else
            {
                schemas[schemaName] = BuildEntitySchemaNode(table);
            }

            // 2. Build Path Operation
            var getOperation = new JsonObject
            {
                ["summary"] = $"Query {domain}.{tableName}",
                ["description"] = $"OData v4 entity set query endpoint for table '{domain}.{schema}.{tableName}'. Supports $select, $top, $skip, $filter, $orderby, $count, $format. Other system query options are rejected (400/501), never ignored.",
                ["tags"] = new JsonArray { domain }
            };

            var parameters = new JsonArray
            {
                // Advertised query options matching runtime enforcement in ODataEndpoints / ODataHandler
                CreateQueryParam("$select", "string", "Comma-separated list of properties of this entity set to select. Unknown properties are rejected with 400."),
                CreateQueryParam("$top", "integer", "Maximum number of records to return (max 1000, default 100)."),
                CreateQueryParam("$skip", "integer", "Number of records to skip for pagination (max 100000)."),
                CreateQueryParam("$filter", "string", "OData v4 filter expression to restrict results (max 4096 characters, max recursion depth 32). Supported operators: eq, ne, gt, ge, lt, le, and, or, not; functions: contains, startswith, endswith, tolower, toupper; literals: strings, numbers, booleans, null, datetimes, guids."),
                CreateQueryParam("$orderby", "string", "Comma-separated list of property names with optional direction ('asc' or 'desc') to sort results (e.g. 'created_at desc, id asc')."),
                CreateQueryParam("$count", "boolean", "Include total count of matching records before pagination ('true' or 'false')."),
                CreateQueryParam("$format", "string", "Requested media type format ('json' or 'parquet').")
            };
            getOperation["parameters"] = parameters;

            // 3. Responses
            var itemRef = modular ? remoteRefUrl : $"#/components/schemas/{schemaName}";
            var responses = new JsonObject
            {
                ["200"] = new JsonObject
                {
                    ["description"] = "Successful OData v4 query response.",
                    ["content"] = new JsonObject
                    {
                        ["application/json"] = new JsonObject
                        {
                            ["schema"] = new JsonObject
                            {
                                ["type"] = "object",
                                ["properties"] = new JsonObject
                                {
                                    ["@odata.context"] = new JsonObject { ["type"] = "string" },
                                    ["@odata.count"] = new JsonObject { ["type"] = "integer" },
                                    ["value"] = new JsonObject
                                    {
                                        ["type"] = "array",
                                        ["items"] = new JsonObject
                                        {
                                            ["$ref"] = itemRef
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                ["400"] = new JsonObject
                {
                    ["description"] = "Invalid OData query option syntax or parameter validation error."
                },
                ["401"] = new JsonObject
                {
                    ["description"] = "Unauthorized. Missing or invalid authentication token."
                },
                ["403"] = new JsonObject
                {
                    ["description"] = "Forbidden. Zero-Trust policy or row/column consent denied."
                }
            };

            getOperation["responses"] = responses;

            paths[pathKey] = new JsonObject
            {
                ["get"] = getOperation
            };
        }

        root["paths"] = paths;
        root["components"] = new JsonObject
        {
            ["schemas"] = schemas
        };

        return root;
    }

    private JsonObject BuildEntitySchemaNode(TableMetadata table)
    {
        var domain = table.Identifier.Domain;
        var schema = table.Identifier.Schema;
        var tableName = table.Identifier.TableName;

        var entityDesc = !string.IsNullOrWhiteSpace(table.Table.Description)
            ? table.Table.Description
            : (!string.IsNullOrWhiteSpace(table.Table.DisplayName)
                ? table.Table.DisplayName
                : $"Entity model for {domain}.{schema}.{tableName}");

        var entitySchema = new JsonObject
        {
            ["type"] = "object",
            ["description"] = entityDesc
        };

        if (!string.IsNullOrWhiteSpace(table.Table.LongDescription))
        {
            entitySchema["x-long-description"] = table.Table.LongDescription;
        }

        var keyView = Autheris.Application.DataSources.Services.TableKeyVisibility.Restrict(table, table.Columns);
        var properties = new JsonObject();
        var requiredCols = new JsonArray();

        foreach (var col in table.Columns)
        {
            var colProp = MapColumnToJsonSchema(col, table);
            properties[col.ColumnName] = colProp;

            if (keyView.PrimaryKeyColumns.Contains(col.ColumnName, StringComparer.OrdinalIgnoreCase))
            {
                requiredCols.Add(col.ColumnName);
            }
            else
            {
                // Masking (consent Mask rules, NULLIFY) can null any non-key column for some caller. The schema is
                // caller-independent (cached per structure version), so every non-key column is nullable (A4-S1).
                MakeNullable(colProp);
            }
        }

        // I404-SC-L3/SC-02: the document is cached per structure version and has no caller context, so it carries no indexes
        // (and never an index name); a caller-specific clear set exists only in describe_dataset and the REST catalog detail.

        entitySchema["properties"] = properties;
        if (requiredCols.Count > 0)
        {
            entitySchema["required"] = requiredCols;
        }

        return entitySchema;
    }

    private static JsonObject CreateQueryParam(string name, string type, string description)
    {
        return new JsonObject
        {
            ["name"] = name,
            ["in"] = "query",
            ["required"] = false,
            ["description"] = description,
            ["schema"] = new JsonObject
            {
                ["type"] = type
            }
        };
    }

    private static JsonObject MapColumnToJsonSchema(TableColumn col, TableMetadata table)
    {
        var node = new JsonObject();
        var dt = col.DataType.Trim().ToLowerInvariant();

        switch (dt)
        {
            case "int":
            case "integer":
            case "smallint":
            case "tinyint":
                node["type"] = "integer";
                node["format"] = "int32";
                break;
            case "bigint":
                node["type"] = "integer";
                node["format"] = "int64";
                break;
            case "decimal":
            case "numeric":
            case "money":
            case "float":
            case "double":
            case "real":
                node["type"] = "number";
                node["format"] = "double";
                break;
            case "bool":
            case "boolean":
            case "bit":
                node["type"] = "boolean";
                break;
            case "date":
                node["type"] = "string";
                node["format"] = "date";
                break;
            case "timestamp":
            case "datetime":
            case "datetime2":
            case "timestamptz":
                node["type"] = "string";
                node["format"] = "date-time";
                break;
            case "uuid":
            case "guid":
                node["type"] = "string";
                node["format"] = "uuid";
                break;
            default:
                node["type"] = "string";
                break;
        }

        if (!string.IsNullOrWhiteSpace(col.Description))
        {
            node["description"] = col.Description;
        }

        if (!string.IsNullOrWhiteSpace(col.LongDescription))
        {
            node["x-long-description"] = col.LongDescription;
        }

        if (col.Meta != null && col.Meta.Count > 0)
        {
            var metaObj = new JsonObject();
            foreach (var kvp in col.Meta)
            {
                metaObj[kvp.Key] = JsonValue.Create(kvp.Value);
            }
            node["x-dbt-meta"] = metaObj;
        }

        if (ClassificationMetadata.IsColumnSensitive(table, col))
        {
            node["x-sensitive"] = true;
        }

        return node;
    }

    private static void MakeNullable(JsonObject colProp)
    {
        if (colProp["type"] is JsonValue typeValue && typeValue.TryGetValue<string>(out var type))
        {
            colProp["type"] = new JsonArray(type, "null");
        }
    }

    private static string FormatSchemaName(TableIdentifier id)
    {
        return $"{id.Domain}_{id.Schema}_{id.TableName}";
    }

    private static void ConvertJsonNodeToYaml(JsonNode? node, StringBuilder sb, int indentLevel)
    {
        if (node == null)
        {
            sb.AppendLine("null");
            return;
        }

        var indent = new string(' ', indentLevel * 2);

        if (node is JsonObject obj)
        {
            if (obj.Count == 0)
            {
                sb.AppendLine("{}");
                return;
            }

            sb.AppendLine();
            foreach (var kvp in obj)
            {
                sb.Append(indent).Append(FormatYamlKey(kvp.Key)).Append(':');
                if (IsInlineYamlValue(kvp.Value))
                {
                    // Scalars, null and empty collections stay on the key's line and need a blank after the colon
                    // ("key: {}"); "key:{}" or "key:null" is not valid YAML.
                    sb.Append(' ');
                    ConvertJsonNodeToYaml(kvp.Value, sb, 0);
                }
                else
                {
                    ConvertJsonNodeToYaml(kvp.Value, sb, indentLevel + 1);
                }
            }
        }
        else if (node is JsonArray arr)
        {
            if (arr.Count == 0)
            {
                sb.AppendLine("[]");
                return;
            }

            sb.AppendLine();
            foreach (var item in arr)
            {
                sb.Append(indent).Append("- ");
                if (IsInlineYamlValue(item))
                {
                    ConvertJsonNodeToYaml(item, sb, 0);
                }
                else
                {
                    ConvertJsonNodeToYaml(item, sb, indentLevel + 1);
                }
            }
        }
        else if (node is JsonValue val)
        {
            // JSON scalars (double-quoted, escaped strings, numbers, booleans) are valid YAML scalars.
            var raw = val.ToJsonString();
            sb.AppendLine(raw);
        }
    }

    /// <summary>True for nodes that are written on the same line as their key or list dash.</summary>
    private static bool IsInlineYamlValue(JsonNode? node) =>
        node is null
        || node is JsonValue
        || (node is JsonObject o && o.Count == 0)
        || (node is JsonArray a && a.Count == 0);

    /// <summary>
    /// Writes a mapping key as a plain scalar where that is safe (paths like /finance/dbo/invoices, $ref, x-foo) and
    /// as a double-quoted string otherwise. Keys such as "@odata.context" must be quoted: '@' is a reserved YAML
    /// indicator and cannot start a plain scalar. Numeric and boolean-like keys (e.g. response code "200") are quoted
    /// so that parsers keep them as strings.
    /// </summary>
    private static string FormatYamlKey(string key)
    {
        if (key.Length == 0 || !IsPlainYamlKey(key))
        {
            return JsonSerializer.Serialize(key);
        }

        return key;
    }

    private static bool IsPlainYamlKey(string key)
    {
        var first = key[0];
        if (!(char.IsAsciiLetter(first) || first == '_' || first == '/' || first == '$'))
        {
            return false;
        }

        foreach (var c in key)
        {
            var allowed = char.IsAsciiLetterOrDigit(c)
                || c is '_' or '/' or '$' or '.' or '-' or '{' or '}' or '(' or ')' or ',' or '=' or '~';
            if (!allowed)
            {
                return false;
            }
        }

        // Words YAML would turn into booleans or null
        return !(key.Equals("true", StringComparison.OrdinalIgnoreCase)
            || key.Equals("false", StringComparison.OrdinalIgnoreCase)
            || key.Equals("null", StringComparison.OrdinalIgnoreCase)
            || key.Equals("yes", StringComparison.OrdinalIgnoreCase)
            || key.Equals("no", StringComparison.OrdinalIgnoreCase)
            || key.Equals("on", StringComparison.OrdinalIgnoreCase)
            || key.Equals("off", StringComparison.OrdinalIgnoreCase));
    }
}
