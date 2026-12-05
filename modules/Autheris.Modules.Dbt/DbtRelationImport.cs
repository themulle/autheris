namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>Issue #392: collects <c>relationships</c> and <c>relationships_combination</c> tests and resolves pending relations.</summary>
internal static class DbtRelationImport
{
    private const string Unresolved = "?";

    public static void CollectTestFromStream(
        string testUniqueId,
        string testName,
        bool hasNamespace,
        bool namespaceInvalidType,
        string? namespaceValue,
        JsonElement kwargs,
        string? attached,
        string? packageName,
        IReadOnlyList<string> eligibleDependsOn,
        string? metadataProjectName,
        bool metadataSeen,
        RelationCollector relations)
    {
        // Intended: several foreign keys to the same parent (role-playing) get distinct default names, while an existing single-relation name never changes.
        // Both the classic kwargs form and the nested arguments form are read; a relationship without a target (to) is reported with a coded warning, not guessed.
        var isSingle = string.Equals(testName, "relationships", StringComparison.OrdinalIgnoreCase);
        var isCombination = string.Equals(testName, "relationships_combination", StringComparison.OrdinalIgnoreCase);
        if (!isSingle && !isCombination)
        {
            return;
        }

        if (kwargs.ValueKind != JsonValueKind.Object)
        {
            relations.Skip(Unresolved, Unresolved, Unresolved, "UNSUPPORTED_FORM");
            return;
        }

        if (isSingle)
        {
            var childColumn = ReadString(kwargs, "column_name");
            var to = ReadString(kwargs, "to");
            var parentColumn = ReadString(kwargs, "field");
            if (string.IsNullOrWhiteSpace(to))
            {
                relations.Skip(Unresolved, Unresolved, Unresolved, "MISSING_TARGET");
                return;
            }

            if (string.IsNullOrWhiteSpace(childColumn))
            {
                relations.Skip(Unresolved, Unresolved, Unresolved, "MISSING_CHILD_COLUMN");
                return;
            }

            relations.TryEnqueuePending(
                testUniqueId,
                testUniqueId,
                eligibleDependsOn.Count,
                () => new DbtPendingRelation(
                    to,
                    attached,
                    eligibleDependsOn,
                    string.IsNullOrWhiteSpace(parentColumn) ? [] : [parentColumn],
                    [childColumn],
                    null,
                    null,
                    Unresolved));
            return;
        }

        // Only the project's own (or no) namespace; a package test of the same name may mean something else.
        string? requiredNamespace = null;
        bool namespaceOk;
        if (!hasNamespace || (!namespaceInvalidType && string.IsNullOrEmpty(namespaceValue)))
        {
            namespaceOk = true;
        }
        else if (namespaceInvalidType)
        {
            namespaceOk = false;
        }
        else if (metadataSeen)
        {
            var ownPackage = metadataProjectName ?? packageName;
            namespaceOk = string.Equals(namespaceValue, ownPackage, StringComparison.OrdinalIgnoreCase);
        }
        else
        {
            // Defer namespace check until metadata.project_name has been read (if metadata appears after nodes).
            namespaceOk = true;
            requiredNamespace = namespaceValue;
        }

        if (!namespaceOk)
        {
            relations.Skip(Unresolved, Unresolved, Unresolved, "UNSUPPORTED_FORM");
            return;
        }

        var to2 = ReadString(kwargs, "to");
        if (string.IsNullOrWhiteSpace(to2))
        {
            relations.Skip(Unresolved, Unresolved, Unresolved, "MISSING_TARGET");
            return;
        }

        var hasRelationName = DbtArtifactStreamingParser.TryGetKwargProperty(kwargs, "relation_name", out var rn);
        var relationName = hasRelationName ? rn : default;
        if (!DbtArtifactStreamingParser.TryGetKwargProperty(kwargs, "columns", out var cols) || cols.ValueKind != JsonValueKind.Array ||
            !DbtArtifactStreamingParser.TryGetKwargProperty(kwargs, "fields", out var fields) || fields.ValueKind != JsonValueKind.Array ||
            relationName.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.String))
        {
            relations.Skip(Unresolved, Unresolved, Unresolved, "UNSUPPORTED_FORM");
            return;
        }

        var parentColumns = DbtArtifactStreamingParser.ReadKeyArrayValue(fields);
        var childColumns = DbtArtifactStreamingParser.ReadKeyArrayValue(cols);
        var explicitName = relationName.ValueKind == JsonValueKind.String ? relationName.GetString() : null;

        relations.TryEnqueuePending(
            testUniqueId,
            testUniqueId,
            eligibleDependsOn.Count,
            () => new DbtPendingRelation(
                to2,
                attached,
                eligibleDependsOn,
                parentColumns,
                childColumns,
                explicitName,
                null,
                Unresolved,
                RequiredNamespace: requiredNamespace,
                FallbackPackageName: packageName));
    }

    /// <summary>Resolves every retained pending relation in deterministic order; unresolved or ambiguous ones are skipped with a reason code.</summary>
    public static void ResolveAll(
        RelationCollector relations,
        DbtManifestReferenceResolver resolver,
        string? metadataProjectName = null)
    {
        var pending = relations.DrainPendingSorted();
        if (pending.Count == 0)
        {
            return;
        }

        var resolvedEntries = new List<(DbtPendingRelation Pending, DbtRelationResolution Resolution, bool ForeignNamespace)>(pending.Count);
        var unnamedChildColumnSets = new Dictionary<(string ParentId, string ChildId), HashSet<string>>();

        foreach (var p in pending)
        {
            if (p.RequiredNamespace is not null)
            {
                var ownPackage = metadataProjectName ?? p.FallbackPackageName;
                if (!string.Equals(p.RequiredNamespace, ownPackage, StringComparison.OrdinalIgnoreCase))
                {
                    resolvedEntries.Add((p, default, true));
                    continue;
                }
            }

            var r = DbtRelationReferenceResolution.Resolve(p, resolver);
            resolvedEntries.Add((p, r, false));

            if (r.ErrorCode is null && r.ParentUniqueId is not null && r.ChildUniqueId is not null &&
                p.OwnerUniqueId is null && p.RelationName is null && IsValidRelationCandidate(p, r))
            {
                var pair = (r.ParentUniqueId, r.ChildUniqueId);
                if (!unnamedChildColumnSets.TryGetValue(pair, out var childKeySets))
                {
                    childKeySets = new HashSet<string>(StringComparer.Ordinal);
                    unnamedChildColumnSets[pair] = childKeySets;
                }

                childKeySets.Add(NormalizeColumnTupleKey(p.ChildColumns));
            }
        }

        foreach (var (p, r, foreignNamespace) in resolvedEntries)
        {
            if (foreignNamespace)
            {
                relations.Skip(Unresolved, Unresolved, Unresolved, "UNSUPPORTED_FORM", reserved: true);
                continue;
            }

            if (r.ErrorCode is not null || r.ParentUniqueId is null || r.ChildUniqueId is null)
            {
                var skipName = p.RelationName ?? RelationNameDefaults.ForParent(r.ParentName);
                relations.Skip(skipName, r.ChildName, r.ParentName, r.ErrorCode ?? "UNKNOWN_MODEL", reserved: true);
                continue;
            }

            string name;
            if (p.RelationName is not null)
            {
                name = p.RelationName;
            }
            else if (p.OwnerUniqueId is null &&
                     unnamedChildColumnSets.TryGetValue((r.ParentUniqueId, r.ChildUniqueId), out var childKeySets) &&
                     childKeySets.Count > 1)
            {
                name = RelationNameDefaults.ForParentAndChildColumns(r.ParentName, p.ChildColumns);
            }
            else
            {
                name = RelationNameDefaults.ForParent(r.ParentName);
            }

            relations.TryAdd(name, r.ParentName, r.ChildName, p.ParentColumns, p.ChildColumns, reserved: true, r.ParentUniqueId, r.ChildUniqueId);
        }
    }

    private static bool IsValidRelationCandidate(DbtPendingRelation p, DbtRelationResolution r) =>
        DbtIdentifierSanitizer.IsValidIdentifier(r.ParentName) &&
        DbtIdentifierSanitizer.IsValidIdentifier(r.ChildName) &&
        AllIdentifiersValid(p.ParentColumns) &&
        AllIdentifiersValid(p.ChildColumns) &&
        RelationKeyRules.Validate(p.ParentColumns, p.ChildColumns) is null;

    private static bool AllIdentifiersValid(IReadOnlyList<string> columns)
    {
        foreach (var c in columns)
        {
            if (!DbtIdentifierSanitizer.IsValidIdentifier(c))
            {
                return false;
            }
        }

        return true;
    }

    private static string NormalizeColumnTupleKey(IReadOnlyList<string> columns) =>
        string.Join('\u0002', columns.Select(static c => c.ToUpperInvariant()));

    private static string? ReadString(JsonElement owner, string property) =>
        DbtArtifactStreamingParser.TryGetKwargProperty(owner, property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
