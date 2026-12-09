namespace Autheris.Domain.Model;

using System.Collections.Generic;
using System.Text.Json.Serialization;

/// <summary>
/// A table read without a usable index. <see cref="Reason"/> is <see cref="NoUsableIndexReason"/> when the catalog declares indexes and none
/// leads with a filter or grouping column, or <see cref="IndexesUnknownReason"/> when the catalog declares no index beyond the key (the source
/// may still have one).
/// </summary>
public sealed record WebSqlIndexHint(
    [property: JsonPropertyName("table")] string Table,
    [property: JsonPropertyName("reason")] string Reason,
    [property: JsonPropertyName("helpfulIndexColumns")] IReadOnlyList<string> HelpfulIndexColumns)
{
    /// <summary>The declared indexes do not serve the statement's filter or grouping.</summary>
    public const string NoUsableIndexReason = "NO_USABLE_INDEX";

    /// <summary>The catalog declares no index beyond the key, so whether the source has a fitting index is unknown.</summary>
    public const string IndexesUnknownReason = "INDEXES_UNKNOWN";
}
