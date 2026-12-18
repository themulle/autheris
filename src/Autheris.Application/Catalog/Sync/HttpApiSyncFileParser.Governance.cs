namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using YamlDotNet.RepresentationModel;

/// <summary>
/// #1940: governance keys of a Git-synced table (<c>description</c>, <c>owner</c>, <c>classification</c>, <c>columns</c>, <c>consent</c>).
/// Every value is untrusted: scalars only, closed vocabularies (protection classes, masking rule types, consent effects), bounded counts and
/// lengths, no control or format characters. Rejection details name the table, column or entry index, never a value.
/// </summary>
internal static partial class HttpApiSyncFileParser
{
    internal const int MaxGovernedColumns = 512;
    internal const int MaxConsentEntriesPerTable = 50;
    private const int MaxGovernanceDescriptionLength = 2000;
    private const int MaxPrincipalReferenceLength = 256;

    /// <summary>The table-level governance keys (shared by <c>kind: http_apis</c> and <c>kind: plugin</c>).</summary>
    internal static readonly string[] GovernanceTableKeys = ["description", "owner", "classification", "columns", "consent"];

    /// <summary>The per-column governance keys (<c>columns.&lt;col&gt;</c>, or inline on a plugin column).</summary>
    internal static readonly string[] GovernanceColumnKeys = ["classification", "pii", "maskingRule"];

    private static readonly HashSet<string> AllowedGovernanceColumnKeys = new(GovernanceColumnKeys, StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> AllowedConsentKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "granteeType",
        "granteeRef",
        "effect",
        "validUntil",
        "description"
    };

    /// <summary>Masking rules accepted in their scalar form (the same set and aliases as the scalar form of the dbt governance import).</summary>
    private static readonly HashSet<string> AllowedMaskingRuleTypes = new(StringComparer.Ordinal)
    {
        "REDACT", "NULLIFY", "HMAC", "MASK_EMAIL", "MASK_IBAN", "MASK_PHONE", "GEO_JITTER", "PARTIAL_MASK", "TOKENIZE"
    };

    [GeneratedRegex(@"\A[A-Za-z_][A-Za-z0-9_.$-]{0,127}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex GovernedColumnNameRegex();

    /// <summary>
    /// Reads the governance keys of <paramref name="table"/>; null when none is present. <paramref name="pluginTable"/> is true for a
    /// <c>kind: plugin</c> table: its <c>description</c> belongs to the table definition and its <c>columns</c> key is the column list (the
    /// column governance is declared inline on each column).
    /// </summary>
    internal static ParsedTableGovernance? ParseTableGovernance(YamlMappingNode table, string tableName, int index, bool pluginTable = false)
    {
        var columnsAreGovernance = !pluginTable;
        var description = pluginTable ? null : ReadGovernanceText(table, "description", $"tables.{tableName}.description", MaxGovernanceDescriptionLength, index);
        var owner = ReadGovernanceText(table, "owner", $"tables.{tableName}.owner", MaxPrincipalReferenceLength, index);
        var classification = ReadProtectionClass(table, "classification", $"tables.{tableName}.classification", index);
        var columns = columnsAreGovernance ? ParseGovernedColumns(table, tableName, index) : null;
        var consent = ParseConsent(table, tableName, index);
        return description is null && owner is null && classification is null && columns is null && consent is null
            ? null
            : new ParsedTableGovernance(description, owner, classification, columns, consent);
    }

    /// <summary>Reads the inline governance keys of one column mapping; null when none is present.</summary>
    internal static ParsedColumnGovernance? ParseColumnGovernance(YamlMappingNode column, string label, int index)
    {
        var classification = ReadProtectionClass(column, "classification", $"{label}.classification", index);
        var pii = ReadOptionalBool(column, "pii", index);
        var maskingRule = ReadMaskingRule(column, $"{label}.maskingRule", index);
        return classification is null && pii is null && maskingRule is null
            ? null
            : new ParsedColumnGovernance(classification, pii, maskingRule);
    }

    private static Dictionary<string, ParsedColumnGovernance>? ParseGovernedColumns(YamlMappingNode table, string tableName, int index)
    {
        var node = GetOptionalMapping(table, "columns", index);
        if (node is null || node.Children.Count == 0)
        {
            return null;
        }

        if (node.Children.Count > MaxGovernedColumns)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.columns has more than {MaxGovernedColumns} entries.");
        }

        var result = new Dictionary<string, ParsedColumnGovernance>(StringComparer.OrdinalIgnoreCase);
        foreach (var (keyNode, valueNode) in node.Children)
        {
            var name = (keyNode as YamlScalarNode)?.Value?.Trim();
            if (string.IsNullOrEmpty(name) || !GovernedColumnNameRegex().IsMatch(name) || valueNode is not YamlMappingNode columnMapping)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.columns entries must be mappings keyed by a valid column name.");
            }

            RejectUnknownKeys(columnMapping, AllowedGovernanceColumnKeys, index);
            var governance = ParseColumnGovernance(columnMapping, $"tables.{tableName}.columns.{name}", index);
            if (governance is not null && !result.TryAdd(name, governance))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.columns.{name} is declared twice.");
            }
        }

        return result.Count > 0 ? result : null;
    }

    private static List<ParsedConsentEntry>? ParseConsent(YamlMappingNode table, string tableName, int index)
    {
        if (!TryGetChild(table, "consent", out var node) || node is YamlScalarNode { Value: null or "" })
        {
            return null;
        }

        if (node is not YamlSequenceNode sequence)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.consent must be a sequence.");
        }

        if (sequence.Children.Count > MaxConsentEntriesPerTable)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"tables.{tableName}.consent has more than {MaxConsentEntriesPerTable} entries.");
        }

        var result = new List<ParsedConsentEntry>(sequence.Children.Count);
        for (var i = 0; i < sequence.Children.Count; i++)
        {
            var label = $"tables.{tableName}.consent[{i.ToString(CultureInfo.InvariantCulture)}]";
            if (sequence.Children[i] is not YamlMappingNode entry)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{label} must be a mapping.");
            }

            RejectUnknownKeys(entry, AllowedConsentKeys, index);
            var granteeType = ReadGovernanceText(entry, "granteeType", $"{label}.granteeType", 32, index);
            var granteeRef = ReadGovernanceText(entry, "granteeRef", $"{label}.granteeRef", MaxPrincipalReferenceLength, index);
            var effect = ReadGovernanceText(entry, "effect", $"{label}.effect", 16, index);
            var rawValidUntil = ReadOptionalString(entry, "validUntil", index)?.Trim();
            if (granteeType is null || granteeRef is null || effect is null || string.IsNullOrEmpty(rawValidUntil))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{label} requires granteeType, granteeRef, effect and validUntil.");
            }

            if (!string.Equals(effect, "Allow", StringComparison.OrdinalIgnoreCase) && !string.Equals(effect, "Deny", StringComparison.OrdinalIgnoreCase))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{label}.effect must be Allow or Deny.");
            }

            // An absolute instant only: a value without an explicit offset would depend on the server time zone.
            if (!DateTimeOffset.TryParseExact(rawValidUntil, ["yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var validUntil) ||
                !(rawValidUntil.EndsWith("Z", StringComparison.OrdinalIgnoreCase) || rawValidUntil.LastIndexOfAny(['+', '-']) > 10))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{label}.validUntil must be an ISO 8601 instant with an offset (for example 2027-06-30T00:00:00Z).");
            }

            var description = ReadGovernanceText(entry, "description", $"{label}.description", GovernanceTextOptions.ConsentDescriptionCeiling, index);
            result.Add(new ParsedConsentEntry(granteeType, granteeRef, effect, validUntil.ToUniversalTime(), description));
        }

        return result.Count > 0 ? result : null;
    }

    private static ProtectionClass? ReadProtectionClass(YamlMappingNode map, string key, string label, int index)
    {
        var raw = ReadOptionalString(map, key, index);
        if (raw is null)
        {
            return null;
        }

        // Only the four canonical classes: an unknown token is rejected instead of being mapped (the commit is the source of truth).
        if (!ProtectionClassExtensions.TryParse(raw, out var parsed))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{label} must be public, internal, confidential or secret.");
        }

        return parsed;
    }

    private static MaskingRule? ReadMaskingRule(YamlMappingNode map, string label, int index)
    {
        var raw = ReadOptionalString(map, "maskingRule", index)?.Trim();
        if (raw is null)
        {
            return null;
        }

        var normalized = NormalizeMaskingRuleType(raw);
        if (!AllowedMaskingRuleTypes.Contains(normalized))
        {
            // Removing a rule ("none") is a relaxation and is never expressed through Git.
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{label} is not a supported masking rule.");
        }

        return new MaskingRule { RuleType = normalized, Replacement = normalized == "REDACT" ? "[REDACTED]" : null };
    }

    private static string NormalizeMaskingRuleType(string raw) => raw.ToUpperInvariant() switch
    {
        "GEOJITTER" => "GEO_JITTER",
        "PARTIAL" or "PARTIALMASK" or "MASK_PARTIAL" => "PARTIAL_MASK",
        "TOKENIZATION" => "TOKENIZE",
        "NULLING" => "NULLIFY",
        "PSEUDONYMIZE" or "PSEUDONYMIZATION" or "HMAC_SHA256" => "HMAC",
        "REDACT_COMPLETE" => "REDACT",
        "EMAIL_MASK" => "MASK_EMAIL",
        "IBAN_MASK" => "MASK_IBAN",
        "PHONE_MASK" => "MASK_PHONE",
        var other => other
    };

    /// <summary>An optional scalar text: trimmed, at most <paramref name="maxLength"/> characters, no control or format characters.</summary>
    private static string? ReadGovernanceText(YamlMappingNode map, string key, string label, int maxLength, int index)
    {
        var raw = ReadOptionalString(map, key, index);
        if (raw is null)
        {
            return null;
        }

        var check = UntrustedText.Normalize(raw, maxLength, allowLineFeed: false);
        if (!check.IsValid || check.Value is { Length: var length } && length > maxLength)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{label} is too long or contains invalid characters.");
        }

        return string.IsNullOrEmpty(check.Value) ? null : check.Value;
    }
}
