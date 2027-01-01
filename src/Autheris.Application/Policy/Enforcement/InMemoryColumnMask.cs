namespace Autheris.Application.Policy.Enforcement;

using System;
using Autheris.Application.Services;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <summary>
/// The one way every in-memory channel (streams, change detection, federation and OLAP staging, GraphQL roots, procedure results, the
/// GraphQL tree) masks a value of a column that the decision masks. The mask comes from the decision (<see cref="TableAccessDecision.ColumnMasks"/>,
/// which already merges the global and the local classification and override facts); the catalog rule map of the metadata is only the
/// input the decision point built that mask from and is read here only for a decision that carries no typed mask for the column
/// (a decision that did not come from the decision point). A column that has no mask at all is redacted (fail closed).
/// </summary>
public static class InMemoryColumnMask
{
    private static readonly MaskingRule DefaultRedact = new() { RuleType = "REDACT" };

    /// <summary>Masks <paramref name="value"/> of <paramref name="column"/> as the <paramref name="decision"/> requires.</summary>
    public static object? Apply(
        TableAccessDecision decision,
        TableMetadata metadata,
        string column,
        object? value,
        IColumnMaskingProvider provider,
        string? defaultHmacKeyId = null,
        MaskingRule? fallback = null)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(column);
        ArgumentNullException.ThrowIfNull(provider);

        var legacy = LegacyRule(decision, metadata, column);
        if (TypedSpec(decision, column) is { } spec
            && provider is ColumnMaskingProvider typedProvider
            && !KeepsRulePath(spec, legacy, fallback))
        {
            try
            {
                return typedProvider.EvaluateClassificationMask(spec, value);
            }
            catch (Exception ex) when (ex is InvalidOperationException or FormatException or OverflowException or InvalidCastException or ArgumentException)
            {
                // a value that does not match the catalog type of the column is redacted (a jitter shows nothing), never raised to the caller
                return spec.Kind == MaskKind.GeoJitter ? null : provider.MaskValue(column, value, fallback ?? DefaultRedact);
            }
        }

        return provider.MaskValue(column, value, EffectiveRule(decision, metadata, column, defaultHmacKeyId, fallback));
    }

    /// <summary>
    /// True when the rule path gives the result the channel has always given and the typed evaluation could differ: a keyed pseudonym of a
    /// catalog HMAC rule (one representation on every channel), a jitter rule whose mode the typed mask cannot express (a typed mask never
    /// reveals more than the rule it replaces), and the default constant of a column without any rule (the channel's own fallback text).
    /// </summary>
    private static bool KeepsRulePath(MaskSpec spec, MaskingRule? legacy, MaskingRule? fallback) => spec.Kind switch
    {
        MaskKind.Hmac => legacy is { IsHmac: true },
        MaskKind.GeoJitter => legacy is { } rule && string.Equals(rule.RuleType?.Trim(), "GEO_JITTER", StringComparison.OrdinalIgnoreCase)
            && spec.Arguments.Decimals == Math.Clamp(rule.Decimals ?? 2, 0, 6),
        MaskKind.Redact => IsRedactRule(legacy) || (legacy is null && fallback is not null && StringOf(spec, spec.Arguments.Constant) == "***"),
        _ => false
    };

    /// <summary>
    /// The mask of <paramref name="column"/> as a rule, for the channels that render the mask themselves (the GraphQL tree) or that evaluate
    /// it through a rule-based provider. A typed mask that no rule can express becomes the constant redaction (never looser).
    /// </summary>
    public static MaskingRule EffectiveRule(
        TableAccessDecision decision,
        TableMetadata metadata,
        string column,
        string? defaultHmacKeyId = null,
        MaskingRule? fallback = null,
        bool scopeHmacKey = true)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(column);

        var legacy = LegacyRule(decision, metadata, column);
        var rule = TypedSpec(decision, column) is { } spec
            ? (spec.Kind == MaskKind.Redact && IsRedactRule(legacy)
                ? legacy!
                : legacy is null && fallback is not null && spec.Kind == MaskKind.Redact && StringOf(spec, spec.Arguments.Constant) == "***"
                ? fallback
                : FromSpec(spec, legacy) ?? fallback ?? DefaultRedact)
            : legacy ?? fallback ?? DefaultRedact;
        return scopeHmacKey ? GatewayExecutionService.WithEffectiveHmacKeyId(rule, defaultHmacKeyId) : rule;
    }

    /// <summary>True when the mask of the column is made of its value (the last digits, the year, a rounded number): no constant can stand for it.</summary>
    internal static bool ShowsPartOfTheValue(TableAccessDecision decision, string column) =>
        TypedSpec(decision, column)?.Kind is MaskKind.PartialMask or MaskKind.GeoJitter or MaskKind.TruncateDate or MaskKind.BucketNumber or MaskKind.RoundNumber or MaskKind.EmailDomain;

    /// <summary>True when the mask shows a constant or nothing, whatever the value is.</summary>
    internal static bool IsConstant(TableAccessDecision decision, TableMetadata metadata, string column, MaskingRule? fallback = null) =>
        TypedSpec(decision, column) is { } spec
            ? spec.Kind is MaskKind.Nullify or MaskKind.Redact or MaskKind.Constant
            : (LegacyRule(decision, metadata, column) ?? fallback ?? DefaultRedact).RuleType?.Trim().ToUpperInvariant() is "REDACT" or "NULLIFY";

    /// <summary>
    /// True when <paramref name="value"/> has the form of the keyed pseudonym <paramref name="pseudonym"/> that the mask of the column gives: 64 hex
    /// digits, or a token of the same domain. False for every mask that is not a pseudonym.
    /// </summary>
    internal static bool HasFormOfPseudonym(TableAccessDecision decision, TableMetadata metadata, string column, object? value, object? pseudonym)
    {
        int digits = TypedSpec(decision, column)?.Kind switch
        {
            MaskKind.Hmac => 64,
            MaskKind.Tokenize => 8,
            null when LegacyRule(decision, metadata, column) is { IsHmac: true } => 64,
            _ => 0
        };
        if (digits == 0 || value is not string text || pseudonym is not string form || text.Length != form.Length || text.Length < digits
            || !text.AsSpan(0, text.Length - digits).SequenceEqual(form.AsSpan(0, form.Length - digits)))
        {
            return false;
        }

        var upper = form.AsSpan(form.Length - digits).ContainsAnyInRange('A', 'F');
        return !text.AsSpan(text.Length - digits).ContainsAnyExcept(upper ? "0123456789ABCDEF" : "0123456789abcdef");
    }

    /// <summary>A catalog REDACT rule: its configured replacement text is what a redacting typed mask shows.</summary>
    private static bool IsRedactRule(MaskingRule? rule) =>
        rule is not null && string.Equals(rule.RuleType?.Trim(), "REDACT", StringComparison.OrdinalIgnoreCase);

    private static MaskSpec? TypedSpec(TableAccessDecision decision, string column) =>
        decision.ColumnMasks is ColumnMaskPolicy typed && typed.TryGetSpec(column, out var spec) ? spec : null;

    private static MaskingRule? LegacyRule(TableAccessDecision decision, TableMetadata metadata, string column)
    {
        var rules = decision.ColumnPolicy?.MaskingRules ?? metadata.ColumnMaskingRules;
        return rules.TryGetValue(column, out var rule) ? rule : null;
    }

    private static MaskingRule? FromSpec(MaskSpec spec, MaskingRule? legacy) => spec.Kind switch
    {
        MaskKind.Nullify => new MaskingRule { RuleType = "NULLIFY" },
        MaskKind.Redact => new MaskingRule { RuleType = "REDACT", Replacement = StringOf(spec, spec.Arguments.Constant) ?? "***" },
        MaskKind.PartialMask => new MaskingRule
        {
            RuleType = "PARTIAL_MASK",
            KeepPrefix = IntOf(spec, spec.Arguments.KeepPrefix),
            KeepSuffix = IntOf(spec, spec.Arguments.KeepSuffix),
            MaskChar = StringOf(spec, spec.Arguments.MaskChar) is { Length: 1 } mc ? mc[0] : '*'
        },
        MaskKind.GeoJitter => new MaskingRule { RuleType = "GEO_JITTER", Decimals = spec.Arguments.Decimals },
        MaskKind.Hmac => legacy is { IsHmac: true } ? legacy : new MaskingRule { RuleType = "HMAC_SHA256" },
        _ => null
    };

    private static string? StringOf(MaskSpec spec, PolicyParameterExpression? parameter) =>
        parameter is not null && spec.Parameters.TryGetValue(parameter.Name, out var bound) ? bound.Value as string : null;

    private static int? IntOf(MaskSpec spec, PolicyParameterExpression? parameter) =>
        parameter is not null && spec.Parameters.TryGetValue(parameter.Name, out var bound) && bound.Value is int value ? value : null;
}
