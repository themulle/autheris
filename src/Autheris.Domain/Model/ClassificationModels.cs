namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Autheris.Domain.Common;

/// <summary>Supported typed mask functions persisted by <c>classification_mask_rules</c> and <c>column_mask_overrides</c>.</summary>
public enum MaskFunction
{
    Nullify,
    Redact,
    TypeSafeRedact,
    Partial,
    Hash,
    Tokenize,
    TruncateDate,
    BucketNumber,
    RoundNumber,
    EmailDomain,
    GeoJitter
}

/// <summary>Catalog metadata visibility when a column is masked under a rule or override.</summary>
public enum CatalogTextVisibility
{
    Visible,
    Hidden
}

/// <summary>Scope and built-in code constants for classifications (global vocabulary and local overrides).</summary>
public static class ClassificationScopes
{
    public const string Global = "*";

    /// <summary>The deployment-local scope: definitions that override or extend the global vocabulary.</summary>
    public const string Local = "local";
    public const string CredentialsCode = "CREDENTIALS";
    public const string PiiCode = "PII";
    public const string PiiSpecialCode = "PII_SPECIAL";
    public const string FinancialCode = "FINANCIAL";
    public const string ConfidentialCode = "CONFIDENTIAL";
    public const string PublicCode = "PUBLIC";
    public const string DefaultMaskRuleCode = "_DEFAULT";

    public static bool IsGlobal(string? scope) =>
        string.Equals(scope, Global, StringComparison.Ordinal);

    /// <summary>True for the deployment-local scope (an override of the global vocabulary).</summary>
    public static bool IsLocal(string? scope) =>
        string.Equals(scope, Local, StringComparison.Ordinal);

    public static string ValidateScope(string scope, bool allowGlobal = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scope);

        if (IsGlobal(scope))
        {
            if (!allowGlobal)
            {
                throw new ArgumentException("Global scope '*' is not valid here; use the local scope.", nameof(scope));
            }

            return Global;
        }

        if (!IsLocal(scope))
        {
            throw new ArgumentException($"Scope must be '{Global}' or '{Local}'.", nameof(scope));
        }

        return Local;
    }
}

/// <summary>Canonical wire codes and restrictiveness ordering for <see cref="MaskFunction"/>.</summary>
public static class ClassificationMaskFunctions
{
    public static string ToCode(MaskFunction function) => function switch
    {
        MaskFunction.Nullify => "NULLIFY",
        MaskFunction.Redact => "REDACT",
        MaskFunction.TypeSafeRedact => "TYPE_SAFE_REDACT",
        MaskFunction.Partial => "PARTIAL",
        MaskFunction.Hash => "HASH",
        MaskFunction.Tokenize => "TOKENIZE",
        MaskFunction.TruncateDate => "TRUNCATE_DATE",
        MaskFunction.BucketNumber => "BUCKET_NUMBER",
        MaskFunction.RoundNumber => "ROUND_NUMBER",
        MaskFunction.EmailDomain => "EMAIL_DOMAIN",
        MaskFunction.GeoJitter => "GEO_JITTER",
        _ => throw new ArgumentOutOfRangeException(nameof(function), function, "Unknown mask function.")
    };

    public static bool TryParse(string? code, out MaskFunction function)
    {
        switch (code)
        {
            case "NULLIFY":
                function = MaskFunction.Nullify;
                return true;
            case "REDACT":
                function = MaskFunction.Redact;
                return true;
            case "TYPE_SAFE_REDACT":
                function = MaskFunction.TypeSafeRedact;
                return true;
            case "PARTIAL":
                function = MaskFunction.Partial;
                return true;
            case "HASH":
                function = MaskFunction.Hash;
                return true;
            case "TOKENIZE":
                function = MaskFunction.Tokenize;
                return true;
            case "TRUNCATE_DATE":
                function = MaskFunction.TruncateDate;
                return true;
            case "BUCKET_NUMBER":
                function = MaskFunction.BucketNumber;
                return true;
            case "ROUND_NUMBER":
                function = MaskFunction.RoundNumber;
                return true;
            case "EMAIL_DOMAIN":
                function = MaskFunction.EmailDomain;
                return true;
            case "GEO_JITTER":
                function = MaskFunction.GeoJitter;
                return true;
            default:
                function = default;
                return false;
        }
    }

    /// <summary>Higher numbers indicate a more restrictive mask function.</summary>
    public static int GetRestrictivenessRank(MaskFunction function) => function switch
    {
        MaskFunction.Nullify => 10,
        MaskFunction.Redact => 9,
        MaskFunction.TypeSafeRedact => 9,
        MaskFunction.Hash => 8,
        MaskFunction.Tokenize => 7,
        MaskFunction.BucketNumber => 6,
        MaskFunction.RoundNumber => 5,
        MaskFunction.TruncateDate => 4,
        MaskFunction.EmailDomain => 3,
        MaskFunction.GeoJitter => 2,
        MaskFunction.Partial => 1,
        _ => throw new ArgumentOutOfRangeException(nameof(function), function, "Unknown mask function.")
    };
}

/// <summary>Canonical database codes for <see cref="CatalogTextVisibility"/>.</summary>
public static class ClassificationCatalogTextVisibilities
{
    public static string ToCode(CatalogTextVisibility visibility) => visibility switch
    {
        CatalogTextVisibility.Visible => "VISIBLE",
        CatalogTextVisibility.Hidden => "HIDDEN",
        _ => throw new ArgumentOutOfRangeException(nameof(visibility), visibility, "Unknown catalog text visibility.")
    };

    public static bool TryParse(string? code, out CatalogTextVisibility visibility)
    {
        switch (code)
        {
            case "VISIBLE":
                visibility = CatalogTextVisibility.Visible;
                return true;
            case "HIDDEN":
                visibility = CatalogTextVisibility.Hidden;
                return true;
            default:
                visibility = default;
                return false;
        }
    }
}

public sealed record DataClassification
{
    public string Scope { get; init; } = ClassificationScopes.Global;
    public required string Code { get; init; }
    public required string DisplayName { get; init; }
    public string? Description { get; init; }
    public string? ParentCode { get; init; }
    public int RestrictionRank { get; init; }
    public bool IsActive { get; init; } = true;
    public int Version { get; init; } = 1;
    public string UpdatedBy { get; init; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; init; }
}

public sealed record ClassificationMaskRule
{
    public string Scope { get; init; } = ClassificationScopes.Global;
    public required string Code { get; init; }
    public MaskFunction MaskFunction { get; init; } = MaskFunction.TypeSafeRedact;
    public string? ParamsJson { get; init; }
    public string? KeyRef { get; init; }
    public CatalogTextVisibility CatalogText { get; init; } = CatalogTextVisibility.Visible;
    public int Version { get; init; } = 1;
    public string UpdatedBy { get; init; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; init; }
}

public sealed record ColumnClassification
{
    public string Scope { get; init; } = ClassificationScopes.Global;
    public required string TableColumnId { get; init; }
    public required string Code { get; init; }
    public required string Source { get; init; }
    public string AssignedBy { get; init; } = string.Empty;
    public DateTimeOffset AssignedAt { get; init; }
}

public sealed record ColumnMaskOverride
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string Scope { get; init; } = ClassificationScopes.Global;
    public required string TableColumnId { get; init; }
    public string? Code { get; init; }
    public MaskFunction MaskFunction { get; init; } = MaskFunction.TypeSafeRedact;
    public string? ParamsJson { get; init; }
    public string? KeyRef { get; init; }
    public CatalogTextVisibility CatalogText { get; init; } = CatalogTextVisibility.Visible;
    public string UpdatedBy { get; init; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; init; }
}

/// <summary>Validates classification definitions, rank invariants, cycles, and local overrides.</summary>
public static class ClassificationHierarchyValidator
{
    public const int MinRestrictionRank = 0;
    public const int MaxRestrictionRank = 100;

    private static readonly Regex ClassificationCodeRegex = new(@"^[A-Z][A-Z0-9_]{1,63}\z", RegexOptions.Compiled);

    public static bool IsValidClassificationCode(string? code) =>
        !string.IsNullOrEmpty(code) && ClassificationCodeRegex.IsMatch(code);

    public static bool IsValidMaskRuleCode(string? code) =>
        string.Equals(code, ClassificationScopes.DefaultMaskRuleCode, StringComparison.Ordinal) ||
        IsValidClassificationCode(code);

    public static IReadOnlyDictionary<string, DataClassification> ResolveEffective(
        IEnumerable<DataClassification> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);

        var effective = new Dictionary<string, DataClassification>(StringComparer.Ordinal);
        var tenantOverrides = new List<DataClassification>();

        foreach (var row in rows)
        {
            if (ClassificationScopes.IsGlobal(row.Scope))
            {
                effective[row.Code] = row;
            }
            else
            {
                tenantOverrides.Add(row);
            }
        }

        foreach (var row in tenantOverrides)
        {
            effective[row.Code] = row;
        }

        return effective;
    }

    public static void ValidateDefinition(
        DataClassification item,
        IReadOnlyDictionary<string, DataClassification> effectiveCatalog)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(effectiveCatalog);

        _ = ClassificationScopes.ValidateScope(item.Scope, allowGlobal: true);

        if (!IsValidClassificationCode(item.Code))
        {
            throw new ArgumentException($"Invalid classification code '{item.Code}'.", nameof(item));
        }

        if (string.IsNullOrWhiteSpace(item.DisplayName))
        {
            throw new ArgumentException("DisplayName is required.", nameof(item));
        }

        if (item.RestrictionRank < MinRestrictionRank || item.RestrictionRank > MaxRestrictionRank)
        {
            throw new ArgumentOutOfRangeException(
                nameof(item),
                item.RestrictionRank,
                $"RestrictionRank must be between {MinRestrictionRank} and {MaxRestrictionRank}.");
        }

        if (item.ParentCode is not null)
        {
            ValidateParentHierarchy(item, effectiveCatalog);
        }

        foreach (var existing in effectiveCatalog.Values)
        {
            if (string.Equals(existing.ParentCode, item.Code, StringComparison.Ordinal) &&
                existing.RestrictionRank < item.RestrictionRank)
            {
                throw new ArgumentException(
                    $"Existing child '{existing.Code}' has restriction rank {existing.RestrictionRank} below parent rank {item.RestrictionRank}.",
                    nameof(item));
            }
        }
    }

    private static void ValidateParentHierarchy(
        DataClassification item,
        IReadOnlyDictionary<string, DataClassification> effectiveCatalog)
    {
        if (string.Equals(item.ParentCode, item.Code, StringComparison.Ordinal))
        {
            throw new ArgumentException($"Classification '{item.Code}' cannot reference itself as parent.", nameof(item));
        }

        if (!effectiveCatalog.TryGetValue(item.ParentCode!, out var parent) || !parent.IsActive)
        {
            throw new ArgumentException($"Parent classification '{item.ParentCode}' was not found or is inactive.", nameof(item));
        }

        if (item.RestrictionRank < parent.RestrictionRank)
        {
            throw new ArgumentException(
                $"Child classification '{item.Code}' rank ({item.RestrictionRank}) cannot be lower than parent '{parent.Code}' rank ({parent.RestrictionRank}).",
                nameof(item));
        }

        var merged = new Dictionary<string, DataClassification>(effectiveCatalog, StringComparer.Ordinal)
        {
            [item.Code] = item
        };

        var visited = new HashSet<string>(StringComparer.Ordinal) { item.Code };
        var cursor = item.ParentCode;
        while (cursor is not null)
        {
            if (!visited.Add(cursor))
            {
                throw new ArgumentException(
                    $"Cycle detected in classification hierarchy involving '{cursor}'.",
                    nameof(item));
            }

            if (!merged.TryGetValue(cursor, out var current))
            {
                break;
            }

            cursor = current.ParentCode;
        }
    }
}

/// <summary>Classification lookup helpers replacing legacy column sensitivity flags while preserving empty-classification fallback.</summary>
public static class ClassificationMetadata
{
    public static bool IsColumnSensitive(TableMetadata? metadata, string columnName) =>
        metadata is not null && IsColumnSensitive(metadata, metadata.GetColumn(columnName), columnName);

    public static bool IsColumnSensitive(TableMetadata? metadata, TableColumn? column, string? columnName = null)
    {
        var name = column?.ColumnName ?? columnName;
        return metadata is not null && !string.IsNullOrWhiteSpace(name) &&
               IsColumnSensitive(metadata.ColumnClassifications, metadata.ColumnMaskingRules, name);
    }

    /// <summary>
    /// The one rule behind every sensitivity check: a column carrying any classification other than PUBLIC is sensitive; a column without
    /// a classification is sensitive when it carries a masking rule.
    /// </summary>
    public static bool IsColumnSensitive(
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> classifications,
        IReadOnlyDictionary<string, MaskingRule> maskingRules,
        string columnName)
    {
        ArgumentNullException.ThrowIfNull(classifications);
        ArgumentNullException.ThrowIfNull(maskingRules);
        if (classifications.TryGetValue(columnName, out var list) && list.Count > 0)
        {
            return DeduplicateScoped(list).Any(static cc => !string.Equals(cc.Code, ClassificationScopes.PublicCode, StringComparison.OrdinalIgnoreCase));
        }

        return maskingRules.ContainsKey(columnName);
    }

    /// <summary>
    /// Ingestion of a source-side sensitivity flag: the flagged columns receive the global PII classification. Additive only;
    /// persisting it never removes a classification (<see cref="Merge"/> keeps every existing one).
    /// </summary>
    public static IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> AssignPii(IEnumerable<TableColumn> flaggedColumns, string source)
    {
        var result = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in flaggedColumns)
        {
            result[column.ColumnName] =
            [
                new ColumnClassification
                {
                    TableColumnId = column.Id.ToString(),
                    Code = ClassificationScopes.PiiCode,
                    Source = source,
                    AssignedBy = "system:ingestion"
                }
            ];
        }

        return result;
    }

    /// <summary>The stored classifications of <paramref name="stored"/> plus a PII classification for each flagged column that has none; stored rows win.</summary>
    public static IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> WithAssignedPii(TableMetadata stored, IEnumerable<TableColumn> flaggedColumns, string source) =>
        Merge(stored.ColumnClassifications, AssignPii(flaggedColumns, source));

    /// <summary>Union of two classification maps (per column, scope and code); a classification of <paramref name="first"/> wins on a duplicate.</summary>
    public static IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> Merge(
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> first,
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> second)
    {
        var merged = new Dictionary<string, List<ColumnClassification>>(StringComparer.OrdinalIgnoreCase);
        foreach (var source in new[] { first, second })
        {
            foreach (var (column, list) in source)
            {
                if (!merged.TryGetValue(column, out var target))
                {
                    target = [];
                    merged[column] = target;
                }

                foreach (var item in list)
                {
                    if (!target.Exists(x => string.Equals(x.Scope, item.Scope, StringComparison.Ordinal) && string.Equals(x.Code, item.Code, StringComparison.Ordinal)))
                    {
                        target.Add(item);
                    }
                }
            }
        }

        return merged.ToDictionary(static kv => kv.Key, static kv => (IReadOnlyList<ColumnClassification>)kv.Value, StringComparer.OrdinalIgnoreCase);
    }

    public static bool IsTableSensitive(TableMetadata? metadata) =>
        metadata is not null && (
            metadata.Columns.Any(c => IsColumnSensitive(metadata, c)) ||
            metadata.ColumnClassifications.Values.SelectMany(static x => x).Any(static cc => !string.Equals(cc.Code, ClassificationScopes.PublicCode, StringComparison.OrdinalIgnoreCase)) ||
            metadata.ColumnMaskingRules.Count > 0);

    public static bool TryGetEffectiveColumnClassifications(TableMetadata metadata, string columnName, out IReadOnlyList<ColumnClassification> effective)
    {
        effective = metadata.ColumnClassifications.TryGetValue(columnName, out var list) && list.Count > 0 ? DeduplicateScoped(list) : [];
        return effective.Count > 0;
    }

    public static IReadOnlyList<ColumnClassification> DeduplicateScoped(IReadOnlyList<ColumnClassification> list)
    {
        if (list.Count == 0) return [];
        var seen = new Dictionary<string, ColumnClassification>(StringComparer.Ordinal);
        foreach (var item in list) if (ClassificationScopes.IsGlobal(item.Scope)) seen[item.Code] = item;
        foreach (var item in list) if (!ClassificationScopes.IsGlobal(item.Scope)) seen[item.Code] = item;
        return seen.Values.OrderBy(static c => c.Code, StringComparer.Ordinal).ToList();
    }

    public static bool IsPiiCode(string code, IReadOnlyDictionary<string, DataClassification>? catalog = null)
    {
        if (string.IsNullOrWhiteSpace(code)) return false;
        if (string.Equals(code, ClassificationScopes.PiiCode, StringComparison.OrdinalIgnoreCase) || string.Equals(code, ClassificationScopes.PiiSpecialCode, StringComparison.OrdinalIgnoreCase)) return true;
        if (catalog is null) return false;
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (string? cur = code; cur is not null && visited.Count < 16 && visited.Add(cur); cur = catalog.TryGetValue(cur, out var def) ? def.ParentCode : null)
            if (string.Equals(cur, ClassificationScopes.PiiCode, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
}
