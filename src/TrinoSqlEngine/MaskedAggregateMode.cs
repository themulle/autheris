namespace TrinoSqlEngine;

/// <summary>What the compiler does with a projection item that aggregates a masked column.</summary>
public enum MaskedAggregateMode
{
    /// <summary>The statement is refused with <see cref="MaskedAggregationException"/> (the default).</summary>
    Refuse = 0,

    /// <summary>
    /// The whole item is replaced by a typed NULL before anything of it is secured or emitted. Every other use of a masked column stays
    /// refused, and so does an item whose replacement cannot be shown to be safe or whose type cannot be derived.
    /// </summary>
    Null = 1
}
