namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using Autheris.Application.Sql;
using Autheris.Domain.Options;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

public static partial class WebSqlEndpoints
{
    private static readonly string[] ScalarTypes = ["string", "number", "boolean"];

    /// <summary>
    /// Serves the WebSQL OpenAPI document. While WebSQL is disabled (or its options are absent) the answer is the plain
    /// not-found result of an unknown route, so the document never describes a disabled endpoint.
    /// </summary>
    internal static IResult GetOpenApiSpec(GatewayOptions? options) =>
        options?.WebSql is { Enabled: true }
            ? Results.Json(BuildOpenApiSpec(options))
            : Results.NotFound();

    /// <summary>Marks the OpenAPI route so <see cref="DisabledOpenApiGuardAsync"/> can answer for it while WebSQL is disabled.</summary>
    internal sealed class OpenApiRouteMetadata
    {
        internal static readonly OpenApiRouteMetadata Instance = new();

        private OpenApiRouteMetadata()
        {
        }
    }

    /// <summary>
    /// Runs after authorization. While WebSQL is disabled an authenticated caller gets the bare 404 an unmatched route gets,
    /// ending the request before the governance, resource-group and egress headers that only matched endpoints add.
    /// </summary>
    internal static Task DisabledOpenApiGuardAsync(HttpContext context, RequestDelegate next)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<OpenApiRouteMetadata>() is not null
            && context.RequestServices.GetService(typeof(IOptionsMonitor<GatewayOptions>)) is IOptionsMonitor<GatewayOptions> live
            && live.CurrentValue.WebSql is not { Enabled: true })
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return Task.CompletedTask;
        }

        return next(context);
    }

    private static Dictionary<string, object> Obj(params (string Key, object Value)[] members)
    {
        var map = new Dictionary<string, object>(members.Length);
        foreach (var (key, value) in members)
        {
            map[key] = value;
        }

        return map;
    }

    private static Dictionary<string, object> Ref(string schema) => Obj(("$ref", "#/components/schemas/" + schema));

    private static Dictionary<string, object> Prim(string type, string? description = null)
    {
        var map = Obj(("type", type));
        if (description is not null)
        {
            map["description"] = description;
        }

        return map;
    }

    private static Dictionary<string, object> ScalarSchemas()
    {
        var one = new List<object>(ScalarTypes.Length);
        foreach (var type in ScalarTypes)
        {
            one.Add(Prim(type));
        }

        return Obj(("oneOf", one));
    }

    private static Dictionary<string, object> DatasetOriginSchema() =>
        Obj(
            ("type", "object"),
            ("required", new[] { "domain", "schema", "name" }),
            ("properties", Obj(
                ("domain", Prim("string")),
                ("schema", Prim("string")),
                ("name", Prim("string")))));

    private static Dictionary<string, object> DatasetFactsSchema()
    {
        var tableItemProperties = Obj(
            ("dataset", Prim("string", "Dataset id domain.schema.table.")),
            ("tags", Obj(("type", "array"), ("items", Prim("string")))),
            ("rowFilterApplied", Prim("boolean")),
            ("rowFilters", Obj(("type", "array"), ("items", Obj(
                ("type", "object"),
                ("properties", Obj(("description", Prim("string")))))))),
            ("container", Obj(
                ("type", "object"),
                ("description", "Optional governance container of the dataset; omitted when unassigned."),
                ("required", new[] { "kind", "id" }),
                ("properties", Obj(
                    ("kind", Obj(("type", "string"), ("enum", new[] { "DOMAIN", "DATA_PRODUCT" }))),
                    ("id", Obj(("type", "string"), ("format", "uuid"))))))),
            ("origin", DatasetOriginSchema()),
            ("origins", Obj(("type", "array"), ("items", DatasetOriginSchema()))));

        return Obj(
            ("type", "object"),
            ("description",
                "Present only when the request set datasetFacts: true. One entry per table the statement reads that you can see in the catalog (others are left out). " +
                "rowFilterApplied means a row filter defined by the data owner or by consent applies to you, not that all rows are returned; virtual and mandatory filters are not reported. " +
                "Descriptions are fixed texts, never SQL or values."),
            ("required", new[] { "truncated", "tables" }),
            ("properties", Obj(
                ("truncated", Prim("boolean", "True when the result was cut by a governed limit.")),
                ("tables", Obj(("type", "array"), ("items", Obj(
                    ("type", "object"),
                    ("required", new[] { "dataset", "tags", "rowFilterApplied", "rowFilters" }),
                    ("properties", tableItemProperties))))))));
    }

    /// <summary>Paging schemas of the request and the result. The only place that describes paging in this document.</summary>
    private static void AddPagingSchemas(Dictionary<string, object> schemas, WebSqlOptions webSql)
    {
        schemas["WebSqlPageRequest"] = Obj(
            ("type", "object"),
            ("required", new[] { "size" }),
            ("properties", Obj(
                ("size", Obj(
                    ("type", "integer"),
                    ("minimum", 1),
                    ("maximum", Autheris.Application.Sql.Paging.WebSqlPagingLimits.MaxPageSize(webSql)),
                    ("description", "Rows per page. A paged statement needs a top-level ORDER BY ending in a unique column and no LIMIT or OFFSET of its own."))),
                ("offset", Obj(
                    ("type", "integer"),
                    ("minimum", 0),
                    ("maximum", webSql.Paging.MaxOffset),
                    ("description", $"Optional starting row offset for structured view requests (0 to {webSql.Paging.MaxOffset}). Requires view.orderBy when greater than 0 and cannot be combined with next. Beyond {webSql.Paging.MaxOffset}, keyset continuation via next still applies."))))));

        schemas["WebSqlNext"] = Obj(
            ("type", "string"),
            ("maxLength", 512),
            ("description",
                "Opaque signed token from a previous answer. Send it with the same sql, parameters and dataSource to get the following page. " +
                $"It is bound to the statement, the parameter values, the caller, the data source and the transport, and expires after {webSql.Paging.TokenLifetimeMinutes} minutes. " +
                "page may be left out; if sent, its size must match."));

        schemas["WebSqlPage"] = Obj(
            ("type", "object"),
            ("required", new[] { "number", "offset", "size" }),
            ("properties", Obj(
                ("number", Prim("integer", "1-based page number.")),
                ("offset", Prim("integer", "Rows skipped before this page.")),
                ("size", Prim("integer", "Rows per page.")))));

        schemas["WebSqlPagingUnavailable"] = Obj(
            ("type", "string"),
            ("enum", new[] { "federated", "statement_has_limit", "order_by_required", "offset_limit", "caller_not_bindable", "procedure" }),
            ("description",
                "Why the answer has no next token. order_by_required, statement_has_limit and federated: the rows came back unpaged under the normal row limit. " +
                $"offset_limit: the next offset would exceed {webSql.Paging.MaxOffset}. caller_not_bindable: the caller has no stable identity. procedure: stored procedure CALL result (single page only)."));
    }

    /// <summary>The optional structured view of the request. The only place that describes it in this document.</summary>
    private static void AddViewSchemas(Dictionary<string, object> schemas)
    {
        var scalar = Obj(("oneOf", new List<object> { Prim("string"), Prim("number"), Prim("boolean") }));

        schemas["WebSqlViewCondition"] = Obj(
            ("type", "object"),
            ("description",
                "One condition, or a group with exactly one of and, or, not. A condition has column, op and, depending on the op, value (eq, ne, gt, gte, lt, lte, contains, startsWith, endsWith) " +
                "or values (in, notIn, between with exactly two). isNull and isNotNull take no value. Values are strings, numbers or booleans and are always bound. " +
                "contains, startsWith and endsWith match literally (wildcards in the value are escaped); letter case follows the data source collation unless caseInsensitive is true."),
            ("properties", Obj(
                ("column", Prim("string", "An output column of the statement, by name.")),
                ("op", Obj(("type", "string"), ("enum", new[]
                {
                    "eq", "ne", "in", "notIn", "contains", "startsWith", "endsWith", "gt", "gte", "lt", "lte", "between", "isNull", "isNotNull"
                }))),
                ("value", scalar),
                ("values", Obj(("type", "array"), ("items", scalar))),
                ("caseInsensitive", Prim("boolean", "Optional (default false). Supported only for contains, startsWith and endsWith; compares case-insensitively across all dialects.")),
                ("and", Obj(("type", "array"), ("items", Ref("WebSqlViewCondition")))),
                ("or", Obj(("type", "array"), ("items", Ref("WebSqlViewCondition")))),
                ("not", Ref("WebSqlViewCondition")))),
            ("additionalProperties", false));

        schemas["WebSqlView"] = Obj(
            ("type", "object"),
            ("description",
                "Optional structured view over the result of the fixed statement, for server-side data grids. It only narrows, groups, aggregates and sorts that result; it never reads more than the statement and is not SQL. " +
                "Columns are the output columns the statement names (or active catalog columns for SELECT * over a single governed table; every expression aliased, no ORDER BY without LIMIT), otherwise 400 SQL_VIEW_INVALID. " +
                "Row rules, consent and masks apply to the statement unchanged; a masked column in filter or orderBy is refused (403 FILTER_ON_MASKED_COLUMN), and in groupBy or aggregates is refused (403 AGGREGATION_ON_MASKED_COLUMN). " +
                $"Limits: filter depth {Autheris.Application.Sql.View.WebSqlViewComposer.MaxFilterDepth}, {Autheris.Application.Sql.View.WebSqlViewComposer.MaxFilterLeaves} conditions, " +
                $"{Autheris.Application.Sql.View.WebSqlViewComposer.MaxStringValueLength} characters per string, {Autheris.Application.Sql.View.WebSqlViewComposer.MaxGroupByColumns} groupBy columns, " +
                $"{Autheris.Application.Sql.View.WebSqlViewComposer.MaxAggregates} aggregates, {Autheris.Application.Sql.View.WebSqlViewComposer.MaxOrderByColumns} sort columns. " +
                "Add a unique column last in orderBy for stable paging."),
            ("properties", Obj(
                ("filter", Ref("WebSqlViewCondition")),
                ("groupBy", Obj(("type", "array"), ("items", Prim("string", "An output column of the statement to group by.")))),
                ("aggregates", Obj(("type", "array"), ("items", Obj(
                    ("type", "object"),
                    ("required", new[] { "fn", "as" }),
                    ("properties", Obj(
                        ("fn", Obj(("type", "string"), ("enum", new[] { "sum", "avg", "min", "max", "count" }))),
                        ("column", Prim("string", "Output column to aggregate (optional for count; emits COUNT(*) when omitted).")),
                        ("as", Prim("string", "Unique identifier alias that must not collide with any output column of the statement.")))),
                    ("additionalProperties", false))))),
                ("orderBy", Obj(("type", "array"), ("items", Obj(
                    ("type", "object"),
                    ("required", new[] { "column" }),
                    ("properties", Obj(
                        ("column", Prim("string")),
                        ("direction", Obj(("type", "string"), ("enum", new[] { "asc", "desc" }))))),
                    ("additionalProperties", false))))),
                ("totalCount", Prim("boolean", "True adds totalCount to the result (a second governed statement over the same statement and filter, or group count when groupBy is set; JSON only, not with wait_timeout, Parquet, or ungrouped aggregates).")))),
            ("additionalProperties", false),
            ("example", System.Text.Json.Nodes.JsonNode.Parse(
                """{"filter":{"and":[{"column":"werk","op":"in","values":["Ehingen","Nenzing"]},{"column":"kunde","op":"contains","value":"bau"},{"column":"betrag","op":"gte","value":10000}]},"orderBy":[{"column":"betrag","direction":"desc"},{"column":"auftrag"}],"totalCount":true}""")!));
    }

    private static Dictionary<string, object> BuildSchemas(WebSqlOptions webSql)
    {
        var schemas = new Dictionary<string, object>();
        AddPagingSchemas(schemas, webSql);

        var listItems = Obj(
            ("type", "array"),
            ("maxItems", webSql.MaxListParameterValues),
            ("items", ScalarSchemas()));

        var parameterValue = Obj(("oneOf", new List<object>
        {
            Prim("string"), Prim("number"), Prim("boolean"), listItems
        }));
        parameterValue["nullable"] = true;

        schemas["WebSqlRequest"] = Obj(
            ("type", "object"),
            ("required", new[] { "sql" }),
            ("properties", Obj(
                ("sql", Obj(
                    ("type", "string"),
                    ("description", "A single SELECT statement. Name tables <dataSource>.<schema>.<table>. Parameters are @name. LIMIT takes an integer literal."),
                    ("example", WebSqlGuideExample.Sql))),
                ("parameters", Obj(
                    ("type", "object"),
                    ("description",
                        "Values for the @name placeholders, keyed by name or @name; names ignore case and two spellings of one name are refused. " +
                        "A value is a string, number, boolean or null. A JSON array is a list parameter, allowed only as the single item of IN (@name) or NOT IN (@name), " +
                        $"with one element type, no null, at most {webSql.MaxListParameterValues} values and {webSql.MaxListParameters} lists per request. " +
                        "Names starting with a double underscore or another gateway-internal prefix are reserved and refused (403 SQL_POLICY_VIOLATION)."),
                    ("additionalProperties", parameterValue),
                    ("example", System.Text.Json.Nodes.JsonNode.Parse(WebSqlGuideExample.ParametersJson)!))),
                ("dataSource", Prim("string", "Data source to run on. Default: the gateway's default data source.")),
                ("view", Ref("WebSqlView")),
                ("page", Ref("WebSqlPageRequest")),
                ("next", Ref("WebSqlNext")),
                ("dryRun", Prim("boolean", "Opt-in: true analyzes the statement for the caller without executing it (the analysis of POST /api/v1/governance/queries/analyze and MCP analyze_query) and returns 200 { dryRun, verdict ALLOWED|DENIED, errorCode, message, costEstimate, maskedColumns, indexHints, diagnostics }. No rows, no statement handle. Not combinable with CALL, view, next or materialize (400 INVALID_QUERY).")),
                ("maskedAggregates", Obj(
                    ("type", "string"),
                    ("enum", new[] { MaskedAggregatesOption.NullValue }),
                    ("nullable", true),
                    ("description", "Opt-in: the string \"null\" (not the JSON literal) returns a select item that aggregates a masked column as a typed NULL with masked: true instead of refusing the statement (403 AGGREGATION_ON_MASKED_COLUMN). Filters, joins, grouping and ordering on masked columns stay refused. Send it again with next. Not combinable with CALL, materialize, a materialized result or Parquet (400 BAD_REQUEST); 422 SQL_CONSTRUCT_NOT_SUPPORTED for data modification, cross-source and semantic statements."))),
                ("datasetFacts", Prim("boolean", "Opt-in: true adds datasetFacts to a plain JSON response (not to statement, poll or Parquet responses): per table the statement reads that you can see, the dataset id, its tags and rowFilterApplied.")),
                ("resultCache", Obj(
                    ("description",
                        "Result cache use (only effective when the gateway result cache is enabled). " +
                        "Send an object { maxAgeSeconds?: integer >= 0, store?: boolean } (default: store true, source TTL), " +
                        "or the string 'default' or deprecated 'bypass' (alias for { maxAgeSeconds: 0 })."),
                    ("oneOf", new List<object>
                    {
                        Obj(("type", "string"), ("enum", new[] { "default", "bypass" })),
                        Obj(
                            ("type", "object"),
                            ("additionalProperties", false),
                            ("properties", Obj(
                                ("maxAgeSeconds", Obj(("type", "integer"), ("minimum", 0), ("description", "Maximum entry age in seconds, clamped to the source TTL. 0 never serves from the cache and re-reads the source."))),
                                ("store", Prim("boolean", "Whether a fresh result is stored (default true). False still reads an existing entry up to maxAgeSeconds and writes neither an entry nor a tombstone.")))))
                    }))))));

        AddViewSchemas(schemas);

        schemas["WebSqlResult"] = Obj(
            ("type", "object"),
            ("required", new[] { "columns", "rows", "rowCount", "truncated" }),
            ("properties", Obj(
                ("columns", Obj(("type", "array"), ("items", Obj(
                    ("type", "object"),
                    ("required", new[] { "name", "type", "nullable", "masked" }),
                    ("properties", Obj(
                        ("name", Prim("string")),
                        ("type", Prim("string", "Trino type name, for example integer, varchar, decimal(12,2) or timestamp(3) with time zone.")),
                        ("nullable", Prim("boolean")),
                        ("masked", Prim("boolean", "True when the caller's column mask applies to the values.")))))))),
                ("rows", Obj(
                    ("type", "array"),
                    ("description", "Objects (column -> value), or arrays in column order with ?format=arrays. Date-time values are ISO 8601 with a Z suffix."),
                    ("items", Obj(("oneOf", new List<object>
                    {
                        Obj(("type", "object"), ("additionalProperties", true)),
                        Obj(("type", "array"), ("items", new Dictionary<string, object>()))
                    }))))),
                ("rowCount", Prim("integer")),
                ("truncated", Prim("boolean", "True when more rows existed than were returned.")),
                (Autheris.Application.Products.StaleReads.FieldName, Obj(("type", "string"), ("format", "date-time"), ("description", "Load time of the oldest rows of a data product that could not be refreshed. Absent when all rows are current."))),
                ("totalCount", Prim("integer", "Rows of the view before paging. Present only when the request asked for view.totalCount.")),
                ("page", Ref("WebSqlPage")),
                ("next", Ref("WebSqlNext")),
                ("pagingUnavailable", Ref("WebSqlPagingUnavailable")),
                ("resultCache", Obj(
                    ("type", "object"),
                    ("description",
                        "Present only when the gateway result cache is enabled and took part in the request. " +
                        "status is hit, miss, store, bypass or ineligible; ageSeconds is present on hit; " +
                        "reason is a fixed code explaining a miss (including max_age when an entry exceeded maxAgeSeconds, and store_disabled when store is false and nothing was stored), store failure or ineligibility."),
                    ("required", new[] { "status" }),
                    ("properties", Obj(
                        ("status", Obj(("type", "string"), ("enum", new[] { "hit", "miss", "store", "bypass", "ineligible" }))),
                        ("ageSeconds", Prim("integer", "Age in seconds of the served entry on a hit.")),
                        ("reason", Prim("string", "Fixed reason code such as max_age, store_disabled, incomplete, too_large, source_disabled, volatile_function or governance_changed.")))))),
                ("datasetFacts", DatasetFactsSchema()),
                ("indexHints", Obj(("type", "array"), ("items", Obj(
                    ("type", "object"),
                    ("required", new[] { "table", "reason", "helpfulIndexColumns" }),
                    ("properties", Obj(
                        ("table", Prim("string")),
                        ("reason", Obj(("type", "string"), ("description", "NO_USABLE_INDEX (the declared indexes do not serve the filter or grouping) or INDEXES_UNKNOWN (the catalog declares no index beyond the key)."), ("example", "NO_USABLE_INDEX"))),
                        ("helpfulIndexColumns", Obj(("type", "array"), ("items", Prim("string")))))))))))));

        // Members: the problem fields plus the allow-listed extension members (see ApiProblems). Optional members are not required.
        AddFunctionSchemas(schemas);

        schemas["Problem"] = Obj(
            ("type", "object"),
            ("description", "RFC 9457 problem details. Branch on code, never on detail."),
            ("required", new[] { "type", "title", "status", "detail", "code" }),
            ("properties", Obj(
                ("type", Obj(("type", "string"), ("example", "urn:autheris:error:SQL_SYNTAX_ERROR"))),
                ("title", Prim("string")),
                ("status", Prim("integer")),
                ("detail", Prim("string")),
                ("instance", Prim("string")),
                ("code", Prim("string", "Stable error code.")),
                ("correlationId", Prim("string")),
                ("traceId", Prim("string")),
                ("limit", Prim("integer", "Optional: the limit that was exceeded.")),
                ("line", Prim("integer", "Optional: line of a syntax error.")),
                ("column", Prim("integer", "Optional: column of a syntax error.")),
                ("hint", Prim("string", "Optional: remediation hint.")),
                ("function", Prim("string", "Optional: the function name of an SQL_FUNCTION_NOT_PERMITTED refusal.")),
                ("reason", Prim("string", "Optional on SQL_FUNCTION_NOT_PERMITTED: federated when the function is permitted on a single source but not in a statement over several sources.")),
                ("retryAfterSeconds", Prim("integer", "Optional: seconds to wait before a retry (429).")))));

        return schemas;
    }

    private static Dictionary<string, object> ProblemResponse(string description, params (string Name, object Schema)[] headers)
    {
        var response = Obj(
            ("description", description),
            ("content", Obj(("application/problem+json", Obj(("schema", Ref("Problem")))))));
        if (headers.Length > 0)
        {
            var map = new Dictionary<string, object>();
            foreach (var (name, schema) in headers)
            {
                map[name] = Obj(("schema", schema));
            }

            response["headers"] = map;
        }

        return response;
    }

    /// <summary>OpenAPI 3.0 description of POST /api/v1/sql (request, result shape, dialect notes).</summary>
    internal static Dictionary<string, object> BuildOpenApiSpec(GatewayOptions? gatewayOptions)
    {
        var webSql = gatewayOptions?.WebSql ?? new WebSqlOptions();

        var post = Obj(
            ("summary", "Run a governed, read-only SQL statement"),
            ("operationId", "executeGovernedWebSql"),
            ("description",
                "Ad-hoc SELECT on the governed catalog. Consent, row filters and masking of the caller are applied to every table. " +
                "Dialect: ANSI/Trino-style (use LIMIT n, not TOP n; LIMIT takes an integer literal; parameters are @name). " +
                "Tables: <dataSource>.<schema>.<table>, or <schema>.<table> in the request's data source (default: the gateway's default data source). " +
                "Only SELECT is allowed unless the instance enables DML. " +
                $"Without LIMIT at most {webSql.DefaultMaxRows} rows are returned and a LIMIT above {webSql.MaxAllowedRows} is capped; statements are at most {webSql.MaxQueryLength} characters; " +
                $"statements running longer than {webSql.ExecutionTimeoutSeconds} s are aborted (504). " +
                "The body is JSON, or plain text (Content-Type text/plain or application/sql) with the statement only."),
            ("parameters", new[]
            {
                Obj(
                    ("name", "format"),
                    ("in", "query"),
                    ("required", false),
                    ("schema", Obj(("type", "string"), ("enum", new[] { "objects", "arrays", "parquet" }))))
            }),
            ("requestBody", Obj(
                ("required", true),
                ("content", Obj(
                    ("application/json", Obj(("schema", Ref("WebSqlRequest")))),
                    ("text/plain", Obj(
                        ("schema", Prim("string")),
                        ("example", "SELECT id, status FROM finance.public.invoices ORDER BY id"))))))),
            ("responses", Obj(
                ("200", Obj(
                    ("description", "Result set"),
                    ("headers", Obj(("X-Autheris-Truncated", Obj(("schema", Prim("string")), ("description", "true when more rows existed."))),
                        (Autheris.Application.Products.StaleReads.HeaderName, Obj(("schema", Obj(("type", "string"), ("format", "date-time"))), ("description", "Present when rows of a data product could not be refreshed: the load time of the oldest of them."))))),
                    ("content", Obj(
                        ("application/json", Obj(("schema", Ref("WebSqlResult")))),
                        ("application/vnd.apache.parquet", Obj(("schema", Obj(("type", "string"), ("format", "binary")))))))))
                ,
                ("400", ProblemResponse("Invalid request. Codes include SQL_SYNTAX_ERROR, SQL_PARAMETER_MISSING, SQL_LIST_PARAM_*, SQL_PAGING_TOKEN_INVALID, SQL_PAGING_UNSUPPORTED, SQL_VIEW_INVALID, QUERY_COST_QUOTA_EXCEEDED (with estimatedCost and maxAllowedCost), BAD_REQUEST.")),
                ("401", Obj(("description", "Not authenticated"))),
                ("403", ProblemResponse("Rejected by the security policy. Codes include SQL_POLICY_DENIED, SQL_POLICY_VIOLATION, SQL_FUNCTION_NOT_PERMITTED (with reason federated when the function is only permitted on a single source), FILTER_ON_MASKED_COLUMN, AGGREGATION_ON_MASKED_COLUMN, SQL_VIEW_NOT_ALLOWED. A SHOW FUNCTIONS statement lists the permitted functions.")),
                ("406", Obj(("description", "The Accept header names no supported format (no body)."))),
                ("409", ProblemResponse("Conflict (DML only).")),
                ("413", ProblemResponse("Request body too large.")),
                ("422", ProblemResponse("Construct not supported or limit exceeded. Codes include SQL_CONSTRUCT_NOT_SUPPORTED, SQL_LIMIT_EXCEEDED, SQL_TIMEZONE_ARGUMENT.")),
                ("429", ProblemResponse("Rate limit or cost budget exhausted (RATE_LIMIT_EXCEEDED, with retryAfterSeconds).", ("Retry-After", Prim("integer")))),
                ("500", ProblemResponse("The statement could not be executed.")),
                ("501", ProblemResponse("Not implemented.")),
                ("502", ProblemResponse("The data source failed.")),
                ("503", ProblemResponse("Temporarily unavailable.")),
                ("504", ProblemResponse("Execution time limit exceeded (SQL_TIMEOUT).")))),
            ("security", new[] { Obj(("basicAuth", Array.Empty<string>())) }));

        return Obj(
            ("openapi", "3.0.3"),
            ("info", Obj(("title", "Autheris WebSQL (ad-hoc SQL)"), ("version", "v1"))),
            ("paths", Obj(("/api/v1/sql", Obj(("post", post))), ("/api/v1/sql/functions", Obj(("get", BuildFunctionsOperation()))))),
            ("components", Obj(
                ("securitySchemes", Obj(("basicAuth", Obj(("type", "http"), ("scheme", "basic"))))),
                ("schemas", BuildSchemas(webSql)))));
    }
}
