namespace Autheris.Application.Governance.Validation;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Application.ConsentRequests;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Row filter predicate AST validation.
/// Enforces column whitelist against table metadata, operator whitelist (=, !=, &lt;, &lt;=, &gt;, &gt;=, IN, NOT IN, LIKE, IS NULL, IS NOT NULL),
/// value type compatibility, and rejects subqueries / arbitrary SQL expressions with 400 BAD_REQUEST.
/// </summary>
public static class RowFilterAstValidator
{
    private static readonly HashSet<string> AllowedOperators = new(StringComparer.OrdinalIgnoreCase)
    {
        "=", "!=", "<>", "<", "<=", ">", ">=",
        "EQ", "NEQ", "LT", "LTE", "GT", "GTE",
        "IN", "NOT IN", "LIKE", "IS NULL", "IS NOT NULL"
    };

    private static readonly Regex SqlInjectionKeywordsRegex = new(@"\b(SELECT|UNION|DROP|INSERT|UPDATE|DELETE|EXEC|EXECUTE|ALTER|CREATE|TRUNCATE|DECLARE|XP_|PG_|INFORMATION_SCHEMA|OR|AND)\b|--|/\*|;|'", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static void Validate(RowFilterInput? input, TableMetadata metadata)
    {
        if (input == null || input.Predicates == null || input.Predicates.Count == 0)
        {
            return;
        }

        ArgumentNullException.ThrowIfNull(metadata);

        var validColumns = metadata.Columns.ToDictionary(c => c.ColumnName, c => c, StringComparer.OrdinalIgnoreCase);

        foreach (var predicate in input.Predicates)
        {
            if (string.IsNullOrWhiteSpace(predicate.ColumnName))
            {
                throw new ConsentRequestException("BAD_REQUEST", "Column name is required in row filter predicate.");
            }

            var colName = predicate.ColumnName.Trim();
            if (!SqlIdentifierGuard.IsValidIdentifier(colName, maxLength: null))
            {
                throw new ConsentRequestException("BAD_REQUEST", $"Invalid column name '{colName}' in row filter predicate.");
            }

            if (!validColumns.TryGetValue(colName, out var colMeta))
            {
                throw new ConsentRequestException("BAD_REQUEST", $"Column '{colName}' does not exist on table '{metadata.Identifier}'.");
            }

            if (SqlInjectionKeywordsRegex.IsMatch(colName))
            {
                throw new ConsentRequestException("BAD_REQUEST", "Subqueries and arbitrary SQL expressions are forbidden in row filter AST.");
            }

            ValidateOperatorAndValue(predicate.Operator, predicate.ValueJson, rejectSqlPatternsInValue: true);
        }
    }

    /// <summary>
    /// The column-independent rules of one literal predicate: operator allow-list, no SQL keywords or comment/quote characters in the
    /// operator or the value, no value for IS NULL / IS NOT NULL, a value otherwise, valid JSON, a non-empty JSON array for IN / NOT IN
    /// and a scalar for every other operator. Shared by every writer of literal row filters.
    /// </summary>
    /// <param name="rejectSqlPatternsInValue">
    /// Also refuse SQL keywords, quotes, <c>;</c> and comment markers inside the value. A writer whose values reach SQL only as bound
    /// parameters or escaped typed literals (the consent row filter builders) passes <c>false</c>, so ordinary text such as
    /// <c>O'Brien</c> or <c>Research and Development</c> stays a valid value.
    /// </param>
    /// <exception cref="ConsentRequestException">Code <c>BAD_REQUEST</c> when a rule is violated.</exception>
    public static void ValidateOperatorAndValue(string? @operator, string? valueJson, bool rejectSqlPatternsInValue)
    {
        if (string.IsNullOrWhiteSpace(@operator))
        {
            throw new ConsentRequestException("BAD_REQUEST", "Operator is required in row filter predicate.");
        }

        var op = @operator.Trim();
        if (!AllowedOperators.Contains(op))
        {
            throw new ConsentRequestException("BAD_REQUEST", $"Operator '{op}' is not permitted in row filter predicate.");
        }

        var normOp = NormalizeOperator(op);

        // Subquery and arbitrary SQL injection prevention
        if (SqlInjectionKeywordsRegex.IsMatch(op))
        {
            throw new ConsentRequestException("BAD_REQUEST", "Subqueries and arbitrary SQL expressions are forbidden in row filter AST.");
        }

        var valJson = valueJson?.Trim();

        if (normOp is "IS NULL" or "IS NOT NULL")
        {
            if (!string.IsNullOrEmpty(valJson) && valJson != "null" && valJson != "[]" && valJson != "\"\"")
            {
                throw new ConsentRequestException("BAD_REQUEST", $"Operator '{op}' does not accept a value.");
            }

            return;
        }

        if (string.IsNullOrWhiteSpace(valJson))
        {
            throw new ConsentRequestException("BAD_REQUEST", $"Value is required for operator '{op}'.");
        }

        // Reject SQL injection / subquery patterns in value text
        if (rejectSqlPatternsInValue && SqlInjectionKeywordsRegex.IsMatch(valJson))
        {
            throw new ConsentRequestException("BAD_REQUEST", "Subqueries and arbitrary SQL expressions are forbidden in row filter AST.");
        }

        // Validate JSON syntax
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(valJson);
        }
        catch (JsonException ex)
        {
            throw new ConsentRequestException("BAD_REQUEST", $"Value JSON is invalid: {ex.Message}");
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (normOp is "IN" or "NOT IN")
            {
                if (root.ValueKind != JsonValueKind.Array)
                {
                    throw new ConsentRequestException("BAD_REQUEST", $"Operator '{op}' requires a JSON array value.");
                }

                if (root.GetArrayLength() == 0)
                {
                    throw new ConsentRequestException("BAD_REQUEST", $"Operator '{op}' requires a non-empty array.");
                }

                foreach (var item in root.EnumerateArray())
                {
                    if (item.ValueKind is JsonValueKind.Array or JsonValueKind.Object)
                    {
                        throw new ConsentRequestException("BAD_REQUEST", $"Operator '{op}' requires an array of scalar values.");
                    }
                }
            }
            else if (root.ValueKind is JsonValueKind.Array or JsonValueKind.Object)
            {
                throw new ConsentRequestException("BAD_REQUEST", $"Scalar operator '{op}' cannot be applied to an array or object.");
            }
        }
    }

    public static IReadOnlyList<ConsentRowFilter> BuildRowFilters(RowFilterInput? input, TableMetadata metadata, Guid consentId)
    {
        if (input == null || input.Predicates == null || input.Predicates.Count == 0)
        {
            return Array.Empty<ConsentRowFilter>();
        }

        Validate(input, metadata);

        var validColumns = metadata.Columns.ToDictionary(c => c.ColumnName, c => c, StringComparer.OrdinalIgnoreCase);
        var result = new List<ConsentRowFilter>();
        int group = int.TryParse(input.FilterGroup, out var g) ? g : 1;

        foreach (var p in input.Predicates)
        {
            var col = validColumns[p.ColumnName.Trim()];
            var normOp = NormalizeOperator(p.Operator.Trim());
            var valType = string.IsNullOrWhiteSpace(p.ValueType) ? col.DataType : p.ValueType.Trim().ToLowerInvariant();
            var valJson = p.ValueJson?.Trim() ?? "[]";
            if (normOp is "IS NULL" or "IS NOT NULL")
            {
                valJson = "[]";
            }

            result.Add(new ConsentRowFilter
            {
                ConsentId = consentId,
                FilterGroup = group,
                TableColumnId = col.Id,
                ColumnName = col.ColumnName,
                Operator = normOp,
                ValueType = valType,
                ValueJson = valJson,
                ValueSource = ConsentRowFilterShape.LiteralSource,
                FilterType = RowFilterType.SimpleColumnPredicate
            });
        }

        return result;
    }

    private static string NormalizeOperator(string op) => op.ToUpperInvariant() switch
    {
        "=" or "EQ" => "EQ",
        "!=" or "<>" or "NEQ" => "NEQ",
        "<" or "LT" => "LT",
        "<=" or "LTE" => "LTE",
        ">" or "GT" => "GT",
        ">=" or "GTE" => "GTE",
        "IN" => "IN",
        "NOT IN" => "NOT IN",
        "LIKE" => "LIKE",
        "IS NULL" => "IS NULL",
        "IS NOT NULL" => "IS NOT NULL",
        _ => op.ToUpperInvariant()
    };
}
