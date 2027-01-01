namespace Autheris.Domain.Model;

using System;
using System.Text.Json.Serialization;

public sealed record MaskingRule
{
    public const int MaxRevealedChars = 16;

    public Guid Id { get; init; } = Guid.NewGuid();
    public Guid TableColumnId { get; init; }

    [JsonPropertyName("rule_type")]
    public string RuleType { get; init; } = "REDACT"; // REDACT, NULLIFY, HMAC, MASK_EMAIL, MASK_PHONE, GEO_JITTER, PARTIAL_MASK, TOKENIZE

    [JsonPropertyName("pattern_or_format")]
    public string? PatternOrFormat { get; init; }

    [JsonPropertyName("replacement")]
    public string? Replacement { get; init; }

    [JsonPropertyName("hmac_key_id")]
    public string? HmacKeyId { get; init; }

    [JsonPropertyName("mode")]
    public string? Mode { get; init; } // GEO_JITTER: "round" (default) or "noise"

    private readonly int? _decimals = 2;

    [JsonPropertyName("decimals")]
    public int? Decimals
    {
        get => _decimals;
        init => _decimals = value.HasValue ? Math.Clamp(value.Value, 0, 6) : 2;
    }

    [JsonPropertyName("radius_meters")]
    public double? RadiusMeters { get; init; } = 500.0; // GEO_JITTER noise: max radius in meters

    [JsonPropertyName("keep_prefix")]
    public int? KeepPrefix { get; init; } = 1; // PARTIAL_MASK: visible prefix characters

    [JsonPropertyName("keep_suffix")]
    public int? KeepSuffix { get; init; } = 0; // PARTIAL_MASK: visible suffix characters

    [JsonPropertyName("mask_char")]
    public char? MaskChar { get; init; } = '*'; // PARTIAL_MASK: masking character

    [JsonPropertyName("fixed_length")]
    public bool? FixedLength { get; init; } = false; // PARTIAL_MASK: hides original length

    [JsonPropertyName("token_domain")]
    public string? TokenDomain { get; init; } // TOKENIZE: e.g. "customer_id", "iban"

    /// <summary>
    /// The mask of a column that a sync registered and nobody decided about yet. It behaves like the rule it is, and in addition no grant,
    /// unmask grant or access profile lifts it (an owner grant reads as always). Any rule that a governance import or a steward sets
    /// replaces it, also a weaker one; a sync neither replaces nor sets it on a column that is already stored.
    /// </summary>
    [JsonPropertyName("awaiting_decision")]
    public bool AwaitingDecision { get; init; }

    /// <summary>The mask a sync gives a column it adds to an existing table.</summary>
    public static MaskingRule ForUndecidedColumn() =>
        new() { RuleType = "REDACT", Replacement = MaskingRuleOverrideMapper.DefaultConstant, AwaitingDecision = true };

    /// <summary>R-POL-12: the one definition of a keyed pseudonymization rule (HMAC, HMAC_SHA256 and the HASH alias).</summary>
    [JsonIgnore]
    public bool IsHmac => (RuleType ?? string.Empty).Trim().ToUpperInvariant() is "HMAC" or "HMAC_SHA256" or "HASH";
}
