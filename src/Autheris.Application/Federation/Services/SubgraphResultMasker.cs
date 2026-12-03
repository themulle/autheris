namespace Autheris.Application.Federation.Services;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Federation.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public sealed class SubgraphResultMasker : ISubgraphResultMasker
{
    private readonly IColumnMaskingProvider _maskingProvider;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<SubgraphResultMasker> _logger;
    private readonly IGatewayRoleEvaluator _roleEvaluator;
    private readonly IFederatedMaskingCatalog? _catalog;

    private static readonly MaskingRule EmailMaskRule = new() { RuleType = "MASK_EMAIL" };
    private static readonly MaskingRule IbanMaskRule = new() { RuleType = "MASK_IBAN" };
    private static readonly MaskingRule PhoneMaskRule = new() { RuleType = "MASK_PHONE" };
    private static readonly MaskingRule RedactMaskRule = new() { RuleType = "REDACT", Replacement = "[REDACTED]" };
    private static readonly Autheris.Domain.Security.GatewayRole[] AdminRoles = [Autheris.Domain.Security.GatewayRole.GovernanceAdmin, Autheris.Domain.Security.GatewayRole.ClusterAdmin];

    public SubgraphResultMasker(
        IColumnMaskingProvider maskingProvider,
        IOptions<GatewayOptions> options,
        ILogger<SubgraphResultMasker> logger,
        IGatewayRoleEvaluator? roleEvaluator = null,
        IFederatedMaskingCatalog? catalog = null)
    {
        _maskingProvider = maskingProvider ?? throw new ArgumentNullException(nameof(maskingProvider));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _roleEvaluator = roleEvaluator ?? new Autheris.Application.Security.GatewayRoleEvaluator();
        _catalog = catalog;
    }

    /// <summary>Per-request classification state: catalog map, config overrides and the fail-closed flag.</summary>
    public sealed class MaskContext
    {
        public static readonly MaskContext Empty = new(new Dictionary<string, MaskingRule?>(), new Dictionary<string, MaskingRule?>(), false);

        public MaskContext(
            IReadOnlyDictionary<string, MaskingRule?> catalog,
            IReadOnlyDictionary<string, MaskingRule?> config,
            bool maskUnknownScalars)
        {
            Catalog = catalog;
            Config = config;
            MaskUnknownScalars = maskUnknownScalars;
        }

        public IReadOnlyDictionary<string, MaskingRule?> Catalog { get; }

        /// <summary>Config overrides; a null rule means the field is explicitly exempt (<c>NONE</c>).</summary>
        public IReadOnlyDictionary<string, MaskingRule?> Config { get; }

        public bool MaskUnknownScalars { get; }
    }

    private Dictionary<string, MaskingRule?> BuildConfigMap()
    {
        var map = new Dictionary<string, MaskingRule?>(StringComparer.Ordinal);
        var configured = _options.Value.Federation.FieldClassifications;
        if (configured == null) return map;

        foreach (var (key, ruleType) in configured)
        {
            if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(ruleType)) continue;
            var normalizedKey = FederatedFieldName.Normalize(key);
            var lastDot = key.LastIndexOf('.', StringComparison.Ordinal);
            var field = FederatedFieldName.Normalize(lastDot >= 0 ? key[(lastDot + 1)..] : key);
            if (field.Length == 0) continue;

            var type = ruleType.Trim().ToUpperInvariant();
            var rule = type == "NONE" ? null : new MaskingRule { RuleType = type, Replacement = "[REDACTED]" };
            map[normalizedKey] = rule;
            map[field] = rule;
        }

        return map;
    }

    private async ValueTask<MaskContext> BuildContextAsync(ClaimsPrincipal? principal, CancellationToken ct)
    {
        var config = BuildConfigMap();
        var failClosedScalars = _options.Value.Federation.DefaultMaskUnknownSensitiveScalars;
        if (_catalog == null)
        {
            return new MaskContext(new Dictionary<string, MaskingRule?>(), config, failClosedScalars);
        }

        try
        {
            var tenant = principal.GetTenantId();
            var classifications = await _catalog.GetClassificationsAsync(tenant, ct).ConfigureAwait(false);
            var catalogMap = new Dictionary<string, MaskingRule?>(classifications.Count, StringComparer.Ordinal);
            foreach (var (name, rule) in classifications)
            {
                catalogMap[name] = rule;
            }

            return new MaskContext(catalogMap, config, false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Catalog lookup failed: fall back to config/heuristic rules and mask unknown non-identifier scalars by default.
            _logger.LogWarning(ex, "Catalog-driven federated masking classification unavailable; applying fail-closed scalar masking (DefaultMaskUnknownSensitiveScalars={FailClosed}).", failClosedScalars);
            return new MaskContext(new Dictionary<string, MaskingRule?>(), config, failClosedScalars);
        }
    }

    public ValueTask<MaskContext> CreateMaskContextAsync(ClaimsPrincipal? principal, CancellationToken cancellationToken = default)
        => BuildContextAsync(principal, cancellationToken);

    public async ValueTask<object?> MaskResultDataAsync(
        object? data,
        ClaimsPrincipal? principal,
        IReadOnlyDictionary<string, string>? aliasToFieldMap,
        CancellationToken cancellationToken = default)
    {
        if (data == null) return null;

        var fedOptions = _options.Value.Federation;
        if (!fedOptions.EnableResultMasking || _options.Value.IsColumnMaskingDisabled)
        {
            return data;
        }

        if (IsAdmin(principal))
        {
            return data;
        }

        var ctx = await BuildContextAsync(principal, cancellationToken).ConfigureAwait(false);
        return MaskRecursive(data, aliasToFieldMap, null, ctx);
    }

    /// <summary>Merges two alias targets into one '|'-separated candidate list (duplicates removed).</summary>
    public static string MergeAliasTargets(string existing, string added)
    {
        var parts = existing.Split('|');
        return Array.IndexOf(parts, added) >= 0 ? existing : existing + "|" + added;
    }

    public bool IsAdmin(ClaimsPrincipal? principal)
    {
        if (principal == null) return false;
        if (_roleEvaluator is Autheris.Application.Security.GatewayRoleEvaluator concrete)
        {
            return concrete.HasRole(principal, Autheris.Domain.Security.GatewayRole.ClusterAdmin) ||
                   concrete.HasGovernanceAdminRole(principal);
        }

        return _roleEvaluator.HasAnyRole(principal, AdminRoles);
    }

    public object? MaskLeaf(string responseName, string fieldName, string? parentType, object? value, MaskContext ctx)
        => MaskLeaf(responseName, fieldName, parentType, value, ctx, out _);

    public object? MaskLeaf(string responseName, string fieldName, string? parentType, object? value, MaskContext ctx, out bool masked)
    {
        if (value == null)
        {
            masked = false;
            return null;
        }

        var fedOptions = _options.Value.Federation;
        if (!fedOptions.EnableResultMasking || _options.Value.IsColumnMaskingDisabled)
        {
            masked = false;
            return value;
        }

        MaskingRule rule;
        var shouldMask = false;

        // 1. Check parentType.fieldName first if parentType is present
        if (!string.IsNullOrEmpty(parentType) && !string.IsNullOrEmpty(fieldName) && ClassifyName($"{parentType}.{fieldName}", ctx, out rule))
        {
            shouldMask = true;
        }
        // 2. Check schema field name
        else if (!string.IsNullOrEmpty(fieldName) && ClassifyName(fieldName, ctx, out rule))
        {
            shouldMask = true;
        }
        // 3. Check response name (alias or field name)
        else if (!string.IsNullOrEmpty(responseName) && ClassifyName(responseName, ctx, out rule))
        {
            shouldMask = true;
        }
        // 4. Fail-closed: mask every non-identifier scalar leaf
        else if (ctx.MaskUnknownScalars && IsScalarLeaf(value) && !IsIdentifierName(fieldName) && !IsIdentifierName(responseName))
        {
            rule = RedactMaskRule;
            shouldMask = true;
        }
        else
        {
            rule = RedactMaskRule;
            shouldMask = false;
        }

        if (!shouldMask)
        {
            // GHSA-xpw9-4m63-69pf: nested value masking
            if (value is IDictionary or IReadOnlyDictionary<string, object?> or IDictionary<string, object?>)
            {
                var maskedDict = MaskRecursive(value, null, null, ctx);
                masked = !ReferenceEquals(maskedDict, value);
                return maskedDict;
            }

            if (value is System.Text.Json.JsonElement jsonElem)
            {
                if (jsonElem.ValueKind == System.Text.Json.JsonValueKind.Object || jsonElem.ValueKind == System.Text.Json.JsonValueKind.Array)
                {
                    var converted = ToMaskableObject(jsonElem);
                    var maskedObj = MaskRecursive(converted, null, null, ctx);
                    var reEncoded = System.Text.Json.JsonSerializer.Serialize(maskedObj);
                    var raw = jsonElem.GetRawText();
                    if (!string.Equals(raw, reEncoded, StringComparison.Ordinal))
                    {
                        masked = true;
                        using var doc = System.Text.Json.JsonDocument.Parse(reEncoded);
                        return doc.RootElement.Clone();
                    }
                }
            }

            masked = false;
            return value;
        }

        masked = true;
        return ApplyMaskToValue(responseName, value, rule);
    }

    private object? ApplyMaskToValue(string name, object? value, MaskingRule rule)
    {
        if (value == null)
        {
            return null;
        }

        if (value is System.Text.Json.JsonElement jsonElem && jsonElem.ValueKind == System.Text.Json.JsonValueKind.Array)
        {
            var converted = ToMaskableObject(jsonElem);
            var maskedArray = ApplyMaskToValue(name, converted, rule);
            var reEncoded = System.Text.Json.JsonSerializer.Serialize(maskedArray);
            using var doc = System.Text.Json.JsonDocument.Parse(reEncoded);
            return doc.RootElement.Clone();
        }

        if (value is IEnumerable list && value is not string && value is not byte[])
        {
            var resultList = new List<object?>();
            foreach (var item in list)
            {
                resultList.Add(item == null ? null : ApplyMaskToValue(name, item, rule));
            }

            return resultList;
        }

        return _maskingProvider.MaskValue(name, value, rule);
    }

    private static object? ToMaskableObject(object? node)
    {
        if (node is System.Text.Json.JsonElement je)
        {
            return je.ValueKind switch
            {
                System.Text.Json.JsonValueKind.Object => je.EnumerateObject().ToDictionary(p => p.Name, p => ToMaskableObject(p.Value), StringComparer.OrdinalIgnoreCase),
                System.Text.Json.JsonValueKind.Array => je.EnumerateArray().Select(item => ToMaskableObject(item)).ToList(),
                System.Text.Json.JsonValueKind.String => je.GetString(),
                System.Text.Json.JsonValueKind.Number => je.TryGetInt64(out var l) ? l : je.TryGetDouble(out var d) ? d : je.GetRawText(),
                System.Text.Json.JsonValueKind.True => true,
                System.Text.Json.JsonValueKind.False => false,
                System.Text.Json.JsonValueKind.Null => null,
                _ => je.GetRawText()
            };
        }
        return node;
    }

    private object? MaskRecursive(object? node, IReadOnlyDictionary<string, string>? aliasToFieldMap, string? path, MaskContext ctx)
    {
        if (node == null) return null;

        if (node is System.Text.Json.JsonElement)
        {
            node = ToMaskableObject(node);
        }

        if (node is IReadOnlyDictionary<string, object?> dict)
        {
            return MaskDictionaryEntries(dict, dict.Count, aliasToFieldMap, path, ctx);
        }

        if (node is IDictionary<string, object?> genericDict)
        {
            return MaskDictionaryEntries(genericDict, genericDict.Count, aliasToFieldMap, path, ctx);
        }

        if (node is IDictionary legacyDict)
        {
            var result = new Dictionary<string, object?>(legacyDict.Count, StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry entry in legacyDict)
            {
                var k = entry.Key?.ToString() ?? string.Empty;
                var v = entry.Value;
                var childPath = AppendPath(path, k);
                if (ShouldMaskField(k, childPath, v, aliasToFieldMap, ctx, out var rule))
                {
                    result[k] = ApplyMaskToValue(k, v, rule);
                }
                else
                {
                    result[k] = MaskRecursive(v, aliasToFieldMap, childPath, ctx);
                }
            }
            return result;
        }

        if (node is IEnumerable list && node is not string)
        {
            // List elements share the path of the list field (indices are not part of the alias path).
            var resultList = new List<object?>();
            foreach (var item in list)
            {
                resultList.Add(MaskRecursive(item, aliasToFieldMap, path, ctx));
            }
            return resultList;
        }

        return node;
    }

    /// <summary>
    /// SEC (Federation alias collision): Builds the alias path, i.e. the chain of response keys separated by '.'
    /// (GraphQL names cannot contain '.', so the separator is unambiguous).
    /// </summary>
    public static string AppendPath(string? parentPath, string responseKey)
        => string.IsNullOrEmpty(parentPath) ? responseKey : parentPath + "." + responseKey;

    /// <summary>
    /// Returns true if the given (real) field name is treated as sensitive by the federated result masker.
    /// </summary>
    public static bool IsMaskedField(string fieldName)
        => !string.IsNullOrEmpty(fieldName) && IsMaskedFieldName(fieldName, out _);

    private static bool ShouldMaskField(
        string responseKey,
        string path,
        object? value,
        IReadOnlyDictionary<string, string>? aliasToFieldMap,
        MaskContext ctx,
        out MaskingRule rule)
    {
        // SEC (Federation alias collision): aliases are resolved per response path ("a.x"), not via a flat global map,
        // so `{ a { x: email } b { x: id } }` masks a.x without the b.x alias overriding it (and vice versa).
        if (aliasToFieldMap != null && aliasToFieldMap.TryGetValue(path, out var realFieldNames))
        {
            // Several candidates ('|'-separated) arise from conflicting type conditions on the same path; any sensitive one masks.
            foreach (var realFieldName in realFieldNames.Split('|'))
            {
                if (ClassifyName(realFieldName, ctx, out rule))
                {
                    return true;
                }
            }
        }

        if (ClassifyName(responseKey, ctx, out rule))
        {
            return true;
        }

        // Fail-closed mode (catalog unavailable): mask every non-identifier scalar leaf.
        if (ctx.MaskUnknownScalars && IsScalarLeaf(value) && !IsIdentifierName(responseKey))
        {
            rule = RedactMaskRule;
            return true;
        }

        rule = RedactMaskRule;
        return false;
    }

    /// <summary>Precedence: explicit config override, then catalog classification, then the legacy name heuristic.</summary>
    private static bool ClassifyName(string fieldName, MaskContext ctx, out MaskingRule rule)
    {
        var normalized = FederatedFieldName.Normalize(fieldName);
        if (ctx.Config.TryGetValue(normalized, out var configured))
        {
            if (configured == null)
            {
                rule = RedactMaskRule;
                return false;
            }

            rule = configured;
            return true;
        }

        if (ctx.Catalog.TryGetValue(normalized, out var cataloged) && cataloged != null)
        {
            rule = cataloged;
            return true;
        }

        return IsMaskedFieldName(fieldName, out rule);
    }

    private Dictionary<string, object?> MaskDictionaryEntries(
        IEnumerable<KeyValuePair<string, object?>> entries,
        int capacity,
        IReadOnlyDictionary<string, string>? aliasToFieldMap,
        string? path,
        MaskContext ctx)
    {
        var result = new Dictionary<string, object?>(capacity, StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in entries)
        {
            var childPath = AppendPath(path, k);
            if (ShouldMaskField(k, childPath, v, aliasToFieldMap, ctx, out var rule))
            {
                result[k] = ApplyMaskToValue(k, v, rule);
            }
            else
            {
                result[k] = MaskRecursive(v, aliasToFieldMap, childPath, ctx);
            }
        }

        return result;
    }

    private static bool IsScalarLeaf(object? value)
    {
        if (value == null)
        {
            return false;
        }

        if (value is string or byte[])
        {
            return true;
        }

        if (value is IDictionary or IReadOnlyDictionary<string, object?> or IDictionary<string, object?>)
        {
            return false;
        }

        if (value is System.Text.Json.JsonElement jsonElem)
        {
            return jsonElem.ValueKind switch
            {
                System.Text.Json.JsonValueKind.Object => false,
                System.Text.Json.JsonValueKind.Null or System.Text.Json.JsonValueKind.Undefined => false,
                System.Text.Json.JsonValueKind.Array => IsJsonScalarArray(jsonElem),
                _ => true
            };
        }

        if (value is IEnumerable seq)
        {
            bool hasScalarItem = false;
            foreach (var item in seq)
            {
                if (item == null)
                {
                    continue;
                }

                if (!IsScalarLeaf(item))
                {
                    return false;
                }

                hasScalarItem = true;
            }

            return hasScalarItem;
        }

        return true;
    }

    private static bool IsJsonScalarArray(System.Text.Json.JsonElement array)
    {
        bool hasScalarItem = false;
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind is System.Text.Json.JsonValueKind.Null or System.Text.Json.JsonValueKind.Undefined)
            {
                continue;
            }

            if (item.ValueKind == System.Text.Json.JsonValueKind.Object)
            {
                return false;
            }

            if (item.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                if (!IsJsonScalarArray(item))
                {
                    return false;
                }

                hasScalarItem = true;
                continue;
            }

            hasScalarItem = true;
        }

        return hasScalarItem;
    }

    private static bool IsIdentifierName(string name)
        => name.Equals("__typename", StringComparison.Ordinal)
           || name.Equals("id", StringComparison.OrdinalIgnoreCase)
           || name.EndsWith("Id", StringComparison.Ordinal);

    private static bool IsMaskedFieldName(string fieldName, out MaskingRule rule)
    {
        var lower = fieldName.ToLowerInvariant();

        if (lower.Contains("email", StringComparison.Ordinal) || lower.EndsWith("mail", StringComparison.Ordinal))
        {
            rule = EmailMaskRule;
            return true;
        }

        if (lower.Contains("iban", StringComparison.Ordinal) || lower.Contains("bankaccount", StringComparison.Ordinal))
        {
            rule = IbanMaskRule;
            return true;
        }

        if (lower.Contains("phone", StringComparison.Ordinal) || lower.Contains("mobile", StringComparison.Ordinal) || lower.Contains("telefon", StringComparison.Ordinal))
        {
            rule = PhoneMaskRule;
            return true;
        }

        if (lower == "ssn" || lower.Contains("socialsecurity", StringComparison.Ordinal) ||
            lower.Contains("salary", StringComparison.Ordinal) || lower.Contains("gehalt", StringComparison.Ordinal) ||
            lower.Contains("compensation", StringComparison.Ordinal) || lower.Contains("wage", StringComparison.Ordinal) ||
            lower.Contains("balance", StringComparison.Ordinal) || lower.Contains("saldo", StringComparison.Ordinal) ||
            lower.Contains("taxid", StringComparison.Ordinal) || lower.Contains("steuernummer", StringComparison.Ordinal) ||
            lower.Contains("birth", StringComparison.Ordinal) || lower.Contains("geburtsdatum", StringComparison.Ordinal) ||
            lower == "diagnosis" || lower == "medicalrecord" ||
            lower == "healthcondition" || lower.Contains("creditcard", StringComparison.Ordinal) ||
            lower.Contains("passwort", StringComparison.Ordinal) || lower.Contains("password", StringComparison.Ordinal) ||
            // SR-L-12: modest floor of additional examples; a heuristic, not a policy (catalog classification is authoritative).
            lower.Contains("taxnumber", StringComparison.Ordinal) || lower.Contains("passport", StringComparison.Ordinal) ||
            lower.Contains("nationalid", StringComparison.Ordinal) || lower.Contains("homeaddress", StringComparison.Ordinal) ||
            lower.Contains("licenseplate", StringComparison.Ordinal))
        {
            rule = RedactMaskRule;
            return true;
        }

        rule = RedactMaskRule;
        return false;
    }
}
