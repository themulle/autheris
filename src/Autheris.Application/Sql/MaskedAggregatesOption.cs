namespace Autheris.Application.Sql;

using System.Text.Json;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;

/// <summary>
/// The request option <c>maskedAggregates</c> of WebSQL and the MCP SQL tools: the one parser and the one refusal every surface uses. Missing or
/// JSON <c>null</c> is the default (a statement that aggregates a masked column is refused); the string <c>"null"</c> returns such an item as a
/// typed NULL. Every other value is refused, never mapped to a mode.
/// </summary>
public static class MaskedAggregatesOption
{
    public const string PropertyName = "maskedAggregates";

    /// <summary>The only value: the string <c>"null"</c>, not the JSON literal.</summary>
    public const string NullValue = "null";

    public const string InvalidMessage =
        "The 'maskedAggregates' option must be the string \"null\" (return aggregates over masked columns as NULL) or be left out.";

    /// <summary>These outputs lose the masked flag of a column, so a later read could not be judged.</summary>
    public const string CombinationMessage =
        "The 'maskedAggregates' option cannot be combined with CALL, materialize, a query on a materialized result or Parquet output.";

    public static bool TryParse(JsonElement? value, out MaskedAggregateMode mode)
    {
        mode = MaskedAggregateMode.Refuse;
        if (value is not { } element || element.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null) return true;
        return element.ValueKind == JsonValueKind.String && TryParse(element.GetString(), out mode);
    }

    public static bool TryParse(string? value, out MaskedAggregateMode mode)
    {
        mode = value == NullValue ? MaskedAggregateMode.Null : MaskedAggregateMode.Refuse;
        return value is null or NullValue;
    }

    /// <summary>Reads the option from the arguments object of a tool call.</summary>
    public static bool TryRead(JsonElement arguments, out MaskedAggregateMode mode) =>
        TryParse(arguments.TryGetProperty(PropertyName, out var value) ? value : null, out mode);

    /// <summary>
    /// Refuses the option on a path that cannot honour it (422 <c>SQL_CONSTRUCT_NOT_SUPPORTED</c>, construct <c>maskedAggregates</c>): data
    /// modification, cross-source and semantic statements. It is never ignored.
    /// </summary>
    public static void EnsureNotRequested(MaskedAggregateMode mode)
    {
        if (mode != MaskedAggregateMode.Refuse)
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "maskedAggregates on this path", SqlConstructCatalog.MaskedAggregates);
        }
    }
}
