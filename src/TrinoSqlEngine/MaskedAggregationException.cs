using System.Security;

namespace TrinoSqlEngine;

/// <summary>
/// A statement used a masked column as an aggregate argument or grouping expression (code <c>AGGREGATION_ON_MASKED_COLUMN</c>).
/// The message carries no column or table name.
/// </summary>
public sealed class MaskedAggregationException : SecurityException
{
    /// <summary>
    /// <see cref="MaskedAggregateMode.Null"/> could replace the item, but its type cannot be derived. Fixed text, safe to show the caller.
    /// </summary>
    public const string UnknownTypeHint = "Wrap the item in CAST(... AS type) or leave it out.";

    public MaskedAggregationException()
        : base("Masked columns must not be used in aggregate functions or GROUP BY.")
    {
    }

    internal MaskedAggregationException(string hint)
        : this()
    {
        Hint = hint;
    }

    /// <summary>A fixed text that tells the caller how to change the item, or null when there is nothing to suggest.</summary>
    public string? Hint { get; }
}
