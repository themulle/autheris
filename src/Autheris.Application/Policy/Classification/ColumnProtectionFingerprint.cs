namespace Autheris.Application.Policy.Classification;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>
/// One value for everything that decides how a protected column is masked: its classifications with the mask rules they inherit, its mask
/// overrides and its masking rule. Stored copies of masked values (the result of a data product) carry it, so a copy that was made under
/// another mask is recognised. It is a hash of names and settings, never of a key or a value.
/// </summary>
internal static class ColumnProtectionFingerprint
{
    private const int MaxHierarchyDepth = 16;

    /// <summary>Null for a column without protection.</summary>
    public static string? Of(EffectiveColumnPolicy policy, ClassificationPolicyCatalog catalog, string column)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(catalog);
        if (!policy.IsProtected(column))
        {
            return null;
        }

        var text = new StringBuilder();
        if (policy.MaskingRules.TryGetValue(column, out var rule))
        {
            text.Append(JsonSerializer.Serialize(rule with { Id = Guid.Empty, TableColumnId = Guid.Empty })).Append('\n');
        }

        foreach (var row in (policy.MaskOverrides.GetValueOrDefault(column) ?? []).OrderBy(static o => o.Scope, StringComparer.Ordinal).ThenBy(static o => o.Code, StringComparer.Ordinal))
        {
            Append(text, row.Scope, row.Code, row.MaskFunction, row.ParamsJson, row.KeyRef);
        }

        foreach (var code in (policy.Classifications.GetValueOrDefault(column) ?? []).Select(static c => c.Code).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            var current = code;
            for (var depth = 0; depth < MaxHierarchyDepth && current is not null; depth++)
            {
                var definition = catalog.Definitions.GetValueOrDefault(current);
                text.Append(current).Append('|').Append(definition?.RestrictionRank).Append('|').Append(definition?.IsActive).Append('\n');
                AppendRule(text, catalog, current);
                current = definition?.ParentCode;
            }

            AppendRule(text, catalog, ClassificationScopes.DefaultMaskRuleCode);
        }

        return Hash(text.ToString());
    }

    /// <summary>One value for the source columns of a derived column; null when none of them is protected.</summary>
    public static string? Combine(IEnumerable<(string Source, string? Fingerprint)> sources)
    {
        var parts = sources.Where(static s => s.Fingerprint is not null).Select(static s => $"{s.Source}={s.Fingerprint}").Order(StringComparer.Ordinal).ToList();
        return parts.Count == 0 ? null : Hash(string.Join('\n', parts));
    }

    private static void AppendRule(StringBuilder text, ClassificationPolicyCatalog catalog, string code)
    {
        if (catalog.MaskRules.TryGetValue(code, out var rule))
        {
            Append(text, null, rule.Code, rule.MaskFunction, rule.ParamsJson, rule.KeyRef);
        }
    }

    private static void Append(StringBuilder text, string? scope, string? code, MaskFunction function, string? parameters, string? keyRef) =>
        text.Append(scope).Append('|').Append(code).Append('|').Append(ClassificationMaskFunctions.ToCode(function)).Append('|').Append(parameters).Append('|').Append(keyRef).Append('\n');

    private static string Hash(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..32];
}
