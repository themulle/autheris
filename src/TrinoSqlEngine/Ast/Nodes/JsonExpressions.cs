namespace TrinoSqlEngine.Ast.Nodes;

using System.Collections.Generic;

/// <summary>
/// A single key/value pair inside a <see cref="JsonObjectExpression"/>.
/// The key is a static field name emitted as a dialect-escaped string literal;
/// the value is a typed <see cref="Expression"/> traversed by all AST visitors and security guards.
/// </summary>
public sealed record JsonObjectField(string Key, Expression Value);

/// <summary>
/// Typed AST node representing a JSON object constructor emitted per dialect:
/// PostgreSQL <c>jsonb_build_object(...)</c> (chunked at 50 fields with <c>||</c>),
/// Databricks <c>named_struct(...)</c>,
/// SQL Server <c>JSON_OBJECT(...)</c>.
/// </summary>
public sealed record JsonObjectExpression(IReadOnlyList<JsonObjectField> Fields) : Expression;

/// <summary>
/// Typed AST node representing a JSON array aggregation emitted per dialect:
/// PostgreSQL <c>COALESCE(jsonb_agg(elem[ ORDER BY ...]), '[]'::jsonb)</c>,
/// Databricks <c>COALESCE(to_json(collect_list(elem)), '[]')</c>,
/// SQL Server <c>COALESCE(JSON_ARRAYAGG(elem[ ORDER BY ...]), '[]')</c>.
/// </summary>
public sealed record JsonArrayAggExpression(
    Expression Element,
    IReadOnlyList<OrderByElement>? OrderBy = null,
    bool CoalesceEmptyArray = true) : Expression;
