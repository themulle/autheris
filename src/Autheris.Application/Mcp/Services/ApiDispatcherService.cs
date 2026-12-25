namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.OData.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Universal dynamic API dispatcher and documentation service for MCP agents (ADR-02, ADR-04).
/// </summary>
public sealed class ApiDispatcherService : IApiDispatcherService
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private readonly IGovernedDataQueryService? _dataQueryService;
    private readonly ICatalogDiscoveryService? _catalogDiscoveryService;
    private readonly IGovernedSqlExecutionService? _sqlExecutionService;
    private readonly IDynamicOpenApiGenerator? _openApiGenerator;
    private readonly ILogger<ApiDispatcherService>? _logger;
    private readonly IReadPathSwitches? _switches;
    private readonly GraphQLOptions _graphQlOptions;
    private readonly AggregationOptions? _aggregationOptions;
    private readonly McpOptions? _mcpOptions;
    private readonly WebSqlOptions? _webSqlOptions;

    /// <summary>The governed SQL route of the HTTP API (<c>POST /api/v1/sql</c>).</summary>
    internal const string SqlEndpoint = "/api/v1/sql";

    /// <summary>Former facade name of <see cref="SqlEndpoint"/>; still accepted, never advertised.</summary>
    internal const string LegacyStatementEndpoint = "/api/v1/statement";

    /// <summary>Whether a lower-cased, trimmed endpoint names the governed SQL route (or its former facade alias).</summary>
    internal static bool IsSqlEndpoint(string normalizedEndpoint) =>
        normalizedEndpoint.Equals(SqlEndpoint, StringComparison.Ordinal) ||
        normalizedEndpoint.Equals(LegacyStatementEndpoint, StringComparison.Ordinal);

    // 115 A-5: what each branch reaches. Without switches (direct construction) everything is allowed, as before.
    private bool DataBranchAllowed => _switches is null || (_switches.RestDataEndpointEnabled && _switches.IsGroupEnabled(McpToolGroup.Query));
    private bool CatalogBranchAllowed => _switches?.IsGroupEnabled(McpToolGroup.Catalog) ?? true;
    private bool StatementBranchAllowed => _switches is null || (_switches.IsGroupEnabled(McpToolGroup.Query) && _switches.IsToolEnabled(McpDatasetTools.QuerySql));
    private bool AccessBranchAllowed => _switches?.IsGroupEnabled(McpToolGroup.Access) ?? true;

    public ApiDispatcherService(
        IGovernedDataQueryService? dataQueryService = null,
        ICatalogDiscoveryService? catalogDiscoveryService = null,
        IGovernedSqlExecutionService? sqlExecutionService = null,
        IDynamicOpenApiGenerator? openApiGenerator = null,
        ILogger<ApiDispatcherService>? logger = null,
        IOptions<GatewayOptions>? gatewayOptions = null,
        IReadPathSwitches? switches = null,
        IOptions<AnalyticsOptions>? analyticsOptions = null)
    {
        _switches = switches;
        _aggregationOptions = analyticsOptions?.Value.Aggregation;
        _graphQlOptions = gatewayOptions?.Value.GraphQL ?? new GraphQLOptions();
        _mcpOptions = gatewayOptions?.Value.Mcp;
        _webSqlOptions = gatewayOptions?.Value.WebSql;
        _dataQueryService = dataQueryService;
        _catalogDiscoveryService = catalogDiscoveryService;
        _sqlExecutionService = sqlExecutionService;
        _openApiGenerator = openApiGenerator;
        _logger = logger;
    }

    public Task<string> DescribeApiAsync(string endpoint, string? method = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(endpoint);
        var normMethod = (method ?? "GET").Trim().ToUpperInvariant();
        var normEndpoint = endpoint.Trim();

        var desc = BuildEndpointDescription(normEndpoint, normMethod, DataBranchAllowed);
        return Task.FromResult(JsonSerializer.Serialize(desc, JsonOpts));
    }

    public async Task<string> InvokeApiAsync(
        string endpoint,
        string method,
        IReadOnlyDictionary<string, object?>? parameters = null,
        object? body = null,
        RequestContext? context = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(method);

        var effectiveContext = context ?? new RequestContext();
        var normMethod = method.Trim().ToUpperInvariant();
        var normEndpoint = endpoint.Trim().ToLowerInvariant();
        var paramDict = parameters ?? new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);

        // 1. Governed REST Data API: /api/v1/data/{domain}/{schema}/{table} or /api/v1/data/{datasetId}
        if (normEndpoint.StartsWith("/api/v1/data", StringComparison.OrdinalIgnoreCase))
        {
            if (!DataBranchAllowed || normMethod != "GET" || !IsDataReadPath(normEndpoint)) return UnknownEndpoint(endpoint, method);
            if (_dataQueryService == null)
            {
                return SerializeError("ServiceUnavailable", 503, "GovernedDataQueryService is not registered.");
            }

            var table = ExtractTableIdentifier(normEndpoint, paramDict);
            if (table == null)
            {
                return SerializeError("InvalidParams", 400, "Could not resolve dataset/table identifier from endpoint or parameters.");
            }

            var select = ExtractStringList(paramDict, "select");
            var filter = ExtractString(paramDict, "filter");
            var orderBy = ExtractString(paramDict, "orderby") ?? ExtractString(paramDict, "order_by");
            // Mcp:MaxResultRows (and an active scope limit) bound the page before the read; a client value only lowers it.
            var limit = Math.Min(ExtractInt(paramDict, "limit") ?? 50, McpRowCap.ResolveToolCap(_mcpOptions));
            var offset = ExtractInt(paramDict, "offset") ?? 0;

            var request = new DatasetQueryRequest(table.Value, select, filter, orderBy, limit, offset, SqlTransports.Mcp);
            var envelope = await _dataQueryService.ExecuteQueryAsync(request, effectiveContext, ct).ConfigureAwait(false);
            McpResultMasking.Report(envelope?.Data.Count > 0 && envelope.Columns.Any(c => c.Masked));
            return JsonSerializer.Serialize(envelope, JsonOpts);
        }

        // 2. Catalog datasets list: /api/v1/catalog/datasets
        if (normEndpoint.Equals("/api/v1/catalog/datasets", StringComparison.OrdinalIgnoreCase))
        {
            if (!CatalogBranchAllowed || normMethod != "GET") return UnknownEndpoint(endpoint, method);
            McpResultMasking.Report(false);
            if (_catalogDiscoveryService == null)
            {
                return SerializeError("ServiceUnavailable", 503, "CatalogDiscoveryService is not registered.");
            }

            var datasets = await _catalogDiscoveryService.ListDatasetsAsync(effectiveContext, ct).ConfigureAwait(false);
            return JsonSerializer.Serialize(new { count = datasets.Count, datasets }, JsonOpts);
        }

        // 3. Catalog dataset detail: /api/v1/catalog/datasets/{datasetId}
        if (normEndpoint.StartsWith("/api/v1/catalog/datasets/", StringComparison.OrdinalIgnoreCase))
        {
            if (!CatalogBranchAllowed || normMethod != "GET") return UnknownEndpoint(endpoint, method);
            McpResultMasking.Report(false);
            if (_catalogDiscoveryService == null)
            {
                return SerializeError("ServiceUnavailable", 503, "CatalogDiscoveryService is not registered.");
            }

            var datasetId = normEndpoint["/api/v1/catalog/datasets/".Length..].Trim('/');
            if (McpDatasetCatalog.TryParseDatasetId(datasetId, out var tableId))
            {
                var detail = await _catalogDiscoveryService.GetDatasetDetailAsync(tableId, effectiveContext, ct).ConfigureAwait(false);
                return detail != null
                    ? JsonSerializer.Serialize(detail, JsonOpts)
                    : SerializeError("NotFound", 404, $"Dataset '{datasetId}' not found or access denied.");
            }

            return SerializeError("InvalidParams", 400, $"Invalid dataset id '{datasetId}'. Format: domain.schema.table.");
        }

        // 4. Catalog search: /api/v1/catalog/search
        if (normEndpoint.StartsWith("/api/v1/catalog/search", StringComparison.OrdinalIgnoreCase))
        {
            if (!CatalogBranchAllowed || normMethod != "GET") return UnknownEndpoint(endpoint, method);
            McpResultMasking.Report(false);
            if (_catalogDiscoveryService == null)
            {
                return SerializeError("ServiceUnavailable", 503, "CatalogDiscoveryService is not registered.");
            }

            var q = ExtractString(paramDict, "q") ?? ExtractString(paramDict, "query") ?? "";
            var domain = ExtractString(paramDict, "domain");
            var results = await _catalogDiscoveryService.SearchCatalogAsync(q, domain, effectiveContext, ct).ConfigureAwait(false);
            return JsonSerializer.Serialize(new { query = q, domain, count = results.Count, results }, JsonOpts);
        }

        // 5. Catalog datasources: /api/v1/catalog/datasources
        if (normEndpoint.StartsWith("/api/v1/catalog/datasources", StringComparison.OrdinalIgnoreCase))
        {
            if (!CatalogBranchAllowed || normMethod != "GET") return UnknownEndpoint(endpoint, method);
            McpResultMasking.Report(false);
            if (_catalogDiscoveryService == null)
            {
                return SerializeError("ServiceUnavailable", 503, "CatalogDiscoveryService is not registered.");
            }

            // Data sources disclose endpoint URLs and authentication state: administrator view only. The class comes from the
            // principal through the canonical resolver; the anonymous default context resolves to "no caller".
            var scope = CallerScopeResolver.Resolve(effectiveContext.User);
            if (!CallerScopeResolver.IsAdminView(scope))
            {
                return SerializeError("Forbidden", 403, CallerScopeResolver.DatasourceListingDenial(effectiveContext.User, scope));
            }

            var datasources = await _catalogDiscoveryService.ListDatasourcesAsync(effectiveContext, ct).ConfigureAwait(false);
            return JsonSerializer.Serialize(new { count = datasources.Count, datasources }, JsonOpts);
        }

        // 6. WebSQL: POST /api/v1/sql (the former facade name /api/v1/statement is an alias)
        if (IsSqlEndpoint(normEndpoint) && normMethod == "POST")
        {
            if (!StatementBranchAllowed) return UnknownEndpoint(endpoint, method);
            if (_sqlExecutionService == null)
            {
                return SerializeError("ServiceUnavailable", 503, "GovernedSqlExecutionService is not registered.");
            }

            var sql = ExtractStatementSql(paramDict, body);

            if (string.IsNullOrWhiteSpace(sql))
            {
                return SerializeError("InvalidParams", 400, "Missing required 'sql' or 'query' parameter for WebSQL execution.");
            }

            var (_, boundedRowLimit, _) = McpRowCap.ResolveSqlRowBounds(_mcpOptions, _webSqlOptions);
            var sqlResult = await _sqlExecutionService.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest(sql, RowLimit: boundedRowLimit, Transport: SqlTransports.Mcp),
                effectiveContext.User,
                ct).ConfigureAwait(false);

            McpResultMasking.Report(sqlResult?.HasPolicyMaskedValues == true);
            return JsonSerializer.Serialize(sqlResult, JsonOpts);
        }

        // 7. Caller access overview (pseudo route, no REST counterpart)
        if (normEndpoint.Equals(ApiRoutes.MeAccess, StringComparison.OrdinalIgnoreCase))
        {
            if (!AccessBranchAllowed) return UnknownEndpoint(endpoint, method);
            McpResultMasking.Report(false);
            var accessInfo = new
            {
                subjectId = effectiveContext.SubjectId.Value,
                roles = effectiveContext.Roles ?? [],
                correlationId = effectiveContext.CorrelationId,
                clientIp = effectiveContext.ClientIp
            };
            return JsonSerializer.Serialize(accessInfo, JsonOpts);
        }

        return UnknownEndpoint(endpoint, method);
    }

    /// <summary>The one producer of the unknown-endpoint answer, so a refused (switched-off) branch and an unknown endpoint cannot diverge.</summary>
    private static string UnknownEndpoint(string endpoint, string method) =>
        SerializeError("EndpointNotFound", 404, $"Endpoint '{endpoint}' [{method}] is not recognized by Autheris dynamic dispatcher.");

    public Task<string> GetStaticOpenApiJsonAsync(CancellationToken ct = default) => Task.FromResult(BuildStaticOpenApiJson());

    public async Task<string> GetOpenApiJsonAsync(CancellationToken ct = default)
    {
        if (_openApiGenerator != null)
        {
            try
            {
                return await _openApiGenerator.GenerateOpenApiJsonAsync(ct: ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Dynamic OpenAPI generator failed; falling back to static specification.");
            }
        }

        return BuildStaticOpenApiJson();
    }

    public Task<string> GetEndpointsDocumentationAsync(CancellationToken ct = default)
    {
        // 115 A-5: the sections of switched-off branches are omitted; the remaining ones are renumbered (default: 1..4 as shipped).
        var sections = new List<string>();
        if (DataBranchAllowed)
        {
            sections.Add("""
                Governed REST Data API
                - **GET /api/v1/data/{domain}/{schema}/{table}**
                  - Description: Queries dataset records under tenant isolation, row filters and column masking.
                  - Query parameters:
                    - `select` (string): Comma-separated columns (e.g. `id,amount,status`).
                    - `filter` (string): Safe AST predicate (e.g. `status eq 'active' and amount gt 100`).
                    - `orderBy` (string): Sorting expression (e.g. `createdDate desc`).
                    - `limit` (int): Page size (default 50, max 1000).
                    - `offset` (int): Offset paging.
                  - Returns: `DatasetQueryEnvelope` with metadata and rows.
                """);
        }

        if (CatalogBranchAllowed)
        {
            sections.Add("""
                Catalog & Discovery API
                - **GET /api/v1/catalog/datasets**: Lists all datasets visible to the caller (grant filtered).
                - **GET /api/v1/catalog/datasets/{datasetId}**: Returns detailed column schema and masking states.
                - **GET /api/v1/catalog/datasources**: Lists registered datasources without leaking secrets.
                - **GET /api/v1/catalog/search?q={query}&domain={domain}**: Fulltext search over datasets and columns.
                """);
        }

        if (StatementBranchAllowed)
        {
            sections.Add("""
                WebSQL & Statement Execution
                - **POST /api/v1/sql**
                  - Description: Executes governed SQL statements with automatic AST rewriting.
                  - Request body: `{ "sql": "SELECT id, email FROM sales.public.customers" }`.
                """);
        }

        if (AccessBranchAllowed)
        {
            sections.Add("""
                Governance & Access Self-Service
                - **GET /api/v1/me/access**: Transparent view of current identity, roles, and access boundaries.
                """);
        }

        var sb = new System.Text.StringBuilder("# Autheris Enterprise Gateway - REST API Documentation");
        for (var i = 0; i < sections.Count; i++)
        {
            var nl = sections[i].IndexOf('\n', StringComparison.Ordinal);
            sb.Append("\n\n## ").Append(i + 1).Append(". ").Append(sections[i][..nl]).Append(sections[i][nl..]);
        }

        return Task.FromResult(sb.ToString());
    }

    public Task<string> GetMcpToolsDocumentationAsync(CancellationToken ct = default) =>
        GetMcpToolsDocumentationAsync(_switches, ct);

    public Task<string> GetMcpToolsDocumentationAsync(IReadPathSwitches? switches, CancellationToken ct = default)
    {
        var effective = switches ?? _switches;
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# Autheris Model Context Protocol (MCP) Tools Reference\n");
        foreach (var tool in McpDatasetTools.Definitions(effective))
        {
            // Lists only what the switches leave on (it used to list every dataset tool regardless of the registry).
            if (effective is not null && !effective.IsToolEnabled(tool.Name))
            {
                continue;
            }

            sb.AppendLine($"### `{tool.Name}`");
            sb.AppendLine($"{tool.Description}\n");
            sb.AppendLine("**Input Schema:**");
            sb.AppendLine("```json");
            sb.AppendLine(tool.InputJsonSchema);
            sb.AppendLine("```\n");
        }
        return Task.FromResult(sb.ToString());
    }

    public Task<string> GetQueryGuideDocumentationAsync(CancellationToken ct = default) =>
        GetQueryGuideDocumentationAsync(_switches, ct);

    public Task<string> GetQueryGuideDocumentationAsync(IReadPathSwitches? switches, CancellationToken ct = default) =>
        Task.FromResult(McpQueryGuideBuilder.Build(switches ?? _switches, _graphQlOptions, _aggregationOptions, _webSqlOptions));

    public Task<IReadOnlyList<QueryGuidePart>> GetQueryGuidePartsAsync(CancellationToken ct = default) =>
        GetQueryGuidePartsAsync(_switches, ct);

    public Task<IReadOnlyList<QueryGuidePart>> GetQueryGuidePartsAsync(IReadPathSwitches? switches, CancellationToken ct = default) =>
        Task.FromResult(McpQueryGuideBuilder.BuildParts(switches ?? _switches, _graphQlOptions, _aggregationOptions, _webSqlOptions));

    public bool? IsQueryGuidePartEnabled(string fileName) =>
        IsQueryGuidePartEnabled(fileName, _switches);

    public bool? IsQueryGuidePartEnabled(string fileName, IReadPathSwitches? switches) =>
        McpQueryGuideBuilder.IsPartEnabled(fileName, _graphQlOptions, _webSqlOptions, switches ?? _switches);

    private static object BuildEndpointDescription(string endpoint, string method, bool dataBranchAllowed)
    {
        // A closed data endpoint falls through to the generic description of an unknown endpoint: no documentation, no confirmation.
        if (dataBranchAllowed && endpoint.StartsWith("/api/v1/data", StringComparison.OrdinalIgnoreCase))
        {
            return new
            {
                endpoint = "/api/v1/data/{domain}/{schema}/{table}",
                method = "GET",
                summary = "Governed REST Data Query API",
                description = "Queries dataset records with server-side column masking and mandatory row filtering.",
                parameters = new object[]
                {
                    new { name = "domain", @in = "path", required = true, type = "string", description = "Business domain" },
                    new { name = "schema", @in = "path", required = true, type = "string", description = "Schema name" },
                    new { name = "table", @in = "path", required = true, type = "string", description = "Table name" },
                    new { name = "select", @in = "query", required = false, type = "string", description = "Comma-separated columns" },
                    new { name = "filter", @in = "query", required = false, type = "string", description = "Predicate expression" },
                    new { name = "orderBy", @in = "query", required = false, type = "string", description = "Sort expression" },
                    new { name = "limit", @in = "query", required = false, type = "integer", @default = 50 },
                    new { name = "offset", @in = "query", required = false, type = "integer", @default = 0 }
                },
                responses = new
                {
                    _200 = new { description = "Dataset query envelope with columns and rows", type = "DatasetQueryEnvelope" },
                    _400 = new { description = "Invalid query or predicate targeting denied columns" },
                    _403 = new { description = "Access denied by table policy" }
                }
            };
        }

        return new
        {
            endpoint,
            method,
            summary = $"Autheris Gateway Endpoint: {endpoint}",
            parameters = Array.Empty<object>(),
            responses = new { _200 = new { description = "Successful operation" } }
        };
    }

    /// <summary>
    /// The SQL text of a <c>POST /api/v1/sql</c> call (parameters first, then the body). Shared with the MCP guardrail so
    /// it checks exactly the statement the dispatcher executes.
    /// </summary>
    internal static string? ExtractStatementSql(IReadOnlyDictionary<string, object?> paramDict, object? body)
    {
        var sql = ExtractString(paramDict, "sql") ?? ExtractString(paramDict, "query");
        if (string.IsNullOrWhiteSpace(sql) && body != null)
        {
            try
            {
                if (body is JsonElement jsonElem)
                {
                    if (jsonElem.TryGetProperty("sql", out var s) || jsonElem.TryGetProperty("query", out s))
                    {
                        sql = s.GetString();
                    }
                }
                else if (body is string rawJson && !string.IsNullOrWhiteSpace(rawJson))
                {
                    using var doc = JsonDocument.Parse(rawJson);
                    if (doc.RootElement.TryGetProperty("sql", out var s) || doc.RootElement.TryGetProperty("query", out s))
                    {
                        sql = s.GetString();
                    }
                }
                else
                {
                    var serialized = JsonSerializer.Serialize(body);
                    using var doc = JsonDocument.Parse(serialized);
                    if (doc.RootElement.TryGetProperty("sql", out var s) || doc.RootElement.TryGetProperty("query", out s))
                    {
                        sql = s.GetString();
                    }
                }
            }
            catch (JsonException) { }
        }

        return sql;
    }

    /// <summary>True for <c>/api/v1/data</c> with at most domain, schema and table; a longer path is another operation of the data API.</summary>
    private static bool IsDataReadPath(string endpoint)
    {
        var segments = endpoint.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return segments.Length is >= 3 and <= 6 && segments[2] == "data";
    }

    internal static TableIdentifier? ExtractTableIdentifier(string endpoint, IReadOnlyDictionary<string, object?> parameters)
    {
        if (parameters.TryGetValue("dataset", out var dsObj) && dsObj is string dsStr && McpDatasetCatalog.TryParseDatasetId(dsStr, out var tid))
        {
            return tid;
        }

        var segments = endpoint.Split('/', StringSplitOptions.RemoveEmptyEntries);
        // /api/v1/data/{datasetId}: one segment in the dataset id form (domain.schema.table).
        if (segments.Length == 4 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "data" &&
            McpDatasetCatalog.TryParseDatasetId(segments[3], out var byId))
        {
            return byId;
        }

        // segments: ["api", "v1", "data", {domain}, {schema}, {table}]; the former two-part facade form defaults the schema to "public".
        if (segments.Length is 5 or 6 && segments[0] == "api" && segments[1] == "v1" && segments[2] == "data")
        {
            var domain = segments[3];
            var schema = segments.Length >= 6 ? segments[4] : "public";
            var table = segments.Length >= 6 ? segments[5] : segments[4];
            return new TableIdentifier(domain, schema, table);
        }

        return null;
    }

    private static string? ExtractString(IReadOnlyDictionary<string, object?> dict, string key)
    {
        if (dict.TryGetValue(key, out var val) && val != null)
        {
            return val is JsonElement je ? je.ToString() : val.ToString();
        }
        return null;
    }

    private static int? ExtractInt(IReadOnlyDictionary<string, object?> dict, string key)
    {
        if (dict.TryGetValue(key, out var val) && val != null)
        {
            if (val is int i) return i;
            if (val is JsonElement je && je.TryGetInt32(out var parsed)) return parsed;
            if (int.TryParse(val.ToString(), out var parsedStr)) return parsedStr;
        }
        return null;
    }

    private static IReadOnlyList<string>? ExtractStringList(IReadOnlyDictionary<string, object?> dict, string key)
    {
        if (!dict.TryGetValue(key, out var val) || val == null) return null;
        if (val is IEnumerable<string> list) return list.ToList();
        if (val is string s) return s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (val is JsonElement je && je.ValueKind == JsonValueKind.Array)
        {
            return je.EnumerateArray().Select(e => e.GetString() ?? "").Where(x => !string.IsNullOrEmpty(x)).ToList();
        }
        return null;
    }

    private static string SerializeError(string error, int status, string message) =>
        JsonSerializer.Serialize(new { error, status, message }, JsonOpts);

    private string BuildStaticOpenApiJson()
    {
        var paths = new List<string>();
        if (DataBranchAllowed)
        {
            paths.Add("""
                "/api/v1/data/{domain}/{schema}/{table}": {
                  "get": {
                    "summary": "Governed REST Data API",
                    "responses": { "200": { "description": "Dataset query envelope" } }
                  }
                }
                """);
        }

        if (CatalogBranchAllowed)
        {
            paths.Add("""
                "/api/v1/catalog/datasets": {
                  "get": {
                    "summary": "List catalog datasets",
                    "responses": { "200": { "description": "Datasets list" } }
                  }
                },
                "/api/v1/catalog/datasources": {
                  "get": {
                    "summary": "List datasources",
                    "responses": { "200": { "description": "Datasources list" } }
                  }
                }
                """);
        }

        if (StatementBranchAllowed)
        {
            paths.Add("""
                "/api/v1/sql": {
                  "post": {
                    "summary": "Execute WebSQL statement",
                    "responses": { "200": { "description": "Governed SQL query result" } }
                  }
                }
                """);
        }

        var body = string.Join(",\n", paths.Select(p => string.Join("\n", p.Split('\n').Select(l => "    " + l))));
        return "{\n" +
               "  \"openapi\": \"3.1.0\",\n" +
               "  \"info\": {\n" +
               "    \"title\": \"Autheris Enterprise Governance Gateway API\",\n" +
               "    \"version\": \"2.0.0\",\n" +
               "    \"description\": \"Governed REST Data API, Catalog Discovery, and WebSQL execution.\"\n" +
               "  },\n" +
               "  \"paths\": {" + (body.Length > 0 ? "\n" + body + "\n  " : string.Empty) + "}\n" +
               "}";
    }
}
