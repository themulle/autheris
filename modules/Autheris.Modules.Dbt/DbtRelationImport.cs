namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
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
        var isSingle = string.Equals(testName, "relationships", StringComparison.OrdinalIgnoreCase);
        var isCombination = string.Equals(testName, "relationships_combination", StringComparison.OrdinalIgnoreCase);
        if ((!isSingle && !isCombination) || kwargs.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        if (isSingle)
        {
            var childColumn = ReadString(kwargs, "column_name");
            var to = ReadString(kwargs, "to");
            var parentColumn = ReadString(kwargs, "field");
            if (string.IsNullOrWhiteSpace(to) || string.IsNullOrWhiteSpace(childColumn))
            {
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

        var relationName = kwargs.TryGetProperty("relation_name", out var rn) ? rn : default;
        var to2 = ReadString(kwargs, "to");
        if (!namespaceOk || string.IsNullOrWhiteSpace(to2) ||
            !kwargs.TryGetProperty("columns", out var cols) || cols.ValueKind != JsonValueKind.Array ||
            !kwargs.TryGetProperty("fields", out var fields) || fields.ValueKind != JsonValueKind.Array ||
            relationName.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.String))
        {
            relations.Skip(Unresolved, Unresolved, Unresolved, "UNSUPPORTED_FORM");
            return;
        }

        relations.TryEnqueuePending(
            testUniqueId,
            testUniqueId,
            eligibleDependsOn.Count,
            () => new DbtPendingRelation(
                to2,
                attached,
                eligibleDependsOn,
                DbtArtifactStreamingParser.ReadKeyArray(kwargs, "fields"),
                DbtArtifactStreamingParser.ReadKeyArray(kwargs, "columns"),
                relationName.ValueKind == JsonValueKind.String ? relationName.GetString() : null,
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
        foreach (var p in relations.DrainPendingSorted())
        {
            if (p.RequiredNamespace is not null)
            {
                var ownPackage = metadataProjectName ?? p.FallbackPackageName;
                if (!string.Equals(p.RequiredNamespace, ownPackage, StringComparison.OrdinalIgnoreCase))
                {
                    relations.Skip(Unresolved, Unresolved, Unresolved, "UNSUPPORTED_FORM", reserved: true);
                    continue;
                }
            }

            var r = DbtRelationReferenceResolution.Resolve(p, resolver);
            var name = p.RelationName ?? RelationNameDefaults.ForParent(r.ParentName);
            if (r.ErrorCode is not null || r.ParentUniqueId is null || r.ChildUniqueId is null)
            {
                relations.Skip(name, r.ChildName, r.ParentName, r.ErrorCode ?? "UNKNOWN_MODEL", reserved: true);
                continue;
            }

            relations.TryAdd(name, r.ParentName, r.ChildName, p.ParentColumns, p.ChildColumns, reserved: true, r.ParentUniqueId, r.ChildUniqueId);
        }
    }

    private static string? ReadString(JsonElement owner, string property) =>
        owner.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
