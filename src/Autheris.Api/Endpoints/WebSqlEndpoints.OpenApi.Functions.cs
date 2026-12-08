namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;

public static partial class WebSqlEndpoints
{
    private static Dictionary<string, object> BuildFunctionsOperation() => Obj(
        ("summary", "List the functions WebSQL permits"),
        ("operationId", "getWebSqlFunctions"),
        ("description",
            "Without sources: the core functions that work in every statement. With sources=a,b (at most 16 visible data sources): the functions " +
            "permitted for a statement over exactly these sources (one SQL source lists its dialect functions, several sources list the federated set). " +
            "The same text is available as SHOW FUNCTIONS [FROM a, b] [LIKE 'pattern']. An unknown, invisible or malformed source is refused with " +
            "403 SQL_POLICY_DENIED and one fixed message. The ETag changes when the permitted set changes; it is never answered with 304 for a refused source."),
        ("parameters", new[]
        {
            Obj(
                ("name", "sources"),
                ("in", "query"),
                ("required", false),
                ("description", "Comma-separated data source names (at most 16, each at most 128 characters of A-Z a-z 0-9 _ -)."),
                ("schema", Prim("string"))),
            Obj(
                ("name", "If-None-Match"),
                ("in", "header"),
                ("required", false),
                ("schema", Prim("string")))
        }),
        ("responses", Obj(
            ("200", Obj(
                ("description", "Permitted functions"),
                ("headers", Obj(
                    ("ETag", Obj(("schema", Prim("string")))),
                    ("Cache-Control", Obj(("schema", Prim("string", "private, no-cache")))))),
                ("content", Obj(("application/json", Obj(("schema", Ref("WebSqlFunctions")))))))),
            ("304", Obj(("description", "The If-None-Match value matches the current set (no body)."))),
            ("400", ProblemResponse("The request was rejected before or while resolving the set: a malformed query string or header (BAD_REQUEST), or an invalid-query failure. The host may answer a malformed header with an empty 400.")),
            ("401", Obj(("description", "Not authenticated"))),
            ("403", ProblemResponse("SQL_POLICY_DENIED for an unknown, invisible or malformed source, or SQL_ENDPOINT_DISABLED.")),
            ("429", ProblemResponse("Rate limit exceeded (RATE_LIMIT_EXCEEDED).", ("Retry-After", Prim("integer")))),
            ("499", Obj(("description", "The client closed the request before the answer was written."))),
            ("500", ProblemResponse("The function set could not be resolved (INTERNAL_ERROR).")),
            ("501", ProblemResponse("Not implemented (a function reference the gateway cannot provide).")),
            ("503", ProblemResponse("Temporarily unavailable (a source or the function reference cannot be reached right now).")),
            ("504", ProblemResponse("Resolution time limit exceeded (SQL_TIMEOUT).")))),
        ("security", new[] { Obj(("basicAuth", Array.Empty<string>())) }));

    private static void AddFunctionSchemas(Dictionary<string, object> schemas)
    {
        var strings = Obj(("type", "array"), ("items", Prim("string")));
        var constructs = Obj(
            ("type", "array"),
            ("items", Obj(
                ("type", "object"),
                ("required", new[] { "name", "syntax", "description" }),
                ("properties", Obj(
                    ("name", Prim("string")),
                    ("syntax", Prim("string")),
                    ("description", Prim("string")))))));
        schemas["WebSqlFunctions"] = Obj(
            ("type", "object"),
            ("required", new[] { "functions", "constructs" }),
            ("properties", Obj(
                ("functions", Obj(("type", "array"), ("items", Obj(
                    ("type", "object"),
                    ("required", new[] { "name", "kind", "scope", "dialects", "federated", "instance", "translated", "deterministic", "description", "signatures" }),
                    ("properties", Obj(
                        ("name", Prim("string")),
                        ("kind", Obj(("type", "string"), ("enum", new[] { "scalar", "aggregate", "window" }))),
                        ("scope", Obj(("type", "string"), ("enum", new[] { "core", "source" }), ("description", "core works in every statement; source only on the listed dialects."))),
                        ("dialects", Obj(("type", "array"), ("items", Obj(("type", "string"), ("enum", new[] { "postgresql", "sqlserver", "oracle", "databricks" }))))),
                        ("federated", Prim("boolean", "True when the function also works in a statement over several sources.")),
                        ("instance", Prim("boolean", "True when this gateway's configuration permits the function.")),
                        ("translated", Prim("boolean", "True when the gateway translates the function to the dialect.")),
                        ("deterministic", Prim("boolean")),
                        ("description", Prim("string")),
                        ("signatures", Obj(("type", "array"), ("items", Obj(
                            ("type", "object"),
                            ("required", new[] { "args", "returns" }),
                            ("properties", Obj(("args", strings), ("returns", Prim("string")))))))),
                        ("example", Prim("string", "Optional single expression example.")))))))),
                ("constructs", constructs))));
    }
}
