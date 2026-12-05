namespace Autheris.Application.Products.Sync;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using Autheris.Application.Common;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class ProductSyncService
{
    public const string GitRepositoryMetaKey = "git_repository";
    public const string GitCommitMetaKey = "git_commit";
    public const string RepositoryDiffersDriftReason = "REPOSITORY_DIFFERS";

    internal static string? NormalizeRepository(string? repository) =>
        GitSyncScopeValidation.TryNormalizeRepository(repository, out var normalized)
            ? normalized
            : throw new ProductSyncRejectedException(ProductSyncReasons.FieldInvalid);

    internal static (HashSet<string> Tokens, Dictionary<(string Schema, string Name), string> ProductRefs) ParseRetireTargets(
        IReadOnlyList<string>? retire)
    {
        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var productRefs = new Dictionary<(string Schema, string Name), string>();
        if (retire is null || retire.Count == 0)
        {
            return (tokens, productRefs);
        }

        if (retire.Count > ProductSyncFileParser.MaxFiles)
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.FieldInvalid);
        }

        foreach (var raw in retire)
        {
            if (!GitSyncScopeValidation.TryNormalizeScopeToken(raw, out var trimmed))
            {
                throw new ProductSyncRejectedException(ProductSyncReasons.FieldInvalid);
            }

            tokens.Add(trimmed);
            if (TrySplitProductRef(trimmed, out var schema, out var name))
            {
                productRefs.TryAdd((schema, name), trimmed);
            }
        }

        return (tokens, productRefs);
    }

    private static bool TrySplitProductRef(string token, out string schema, out string name)
    {
        foreach (var sep in new[] { '.', '/' })
        {
            var idx = token.IndexOf(sep, StringComparison.Ordinal);
            if (idx > 0 && idx == token.LastIndexOf(sep, StringComparison.Ordinal) && idx < token.Length - 1)
            {
                var left = token[..idx].ToLowerInvariant();
                var right = token[(idx + 1)..].ToLowerInvariant();
                if (SqlIdentifierGuard.IsValidIdentifier(left, maxLength: 63) &&
                    left[0] != '_' &&
                    SqlIdentifierGuard.IsValidIdentifier(right, maxLength: 63) &&
                    right[0] != '_')
                {
                    schema = left;
                    name = right;
                    return true;
                }
            }
        }

        schema = string.Empty;
        name = string.Empty;
        return false;
    }

    internal static string? GetRepository(DataProduct? product) =>
        product?.SourceMeta is not null &&
        product.SourceMeta.TryGetValue(GitRepositoryMetaKey, out var value) &&
        !string.IsNullOrWhiteSpace(value)
            ? value.Trim()
            : null;

    private static IReadOnlyDictionary<string, string> BuildSyncSourceMeta(
        IReadOnlyDictionary<string, string>? existing,
        string commit,
        string? normalizedRepository)
    {
        var meta = existing is not null
            ? new Dictionary<string, string>(existing, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        meta[GitCommitMetaKey] = commit;
        if (normalizedRepository is not null)
        {
            meta[GitRepositoryMetaKey] = normalizedRepository;
        }

        return meta;
    }

    private static bool FixedTimeHexEquals(string? candidateHex, string expectedHexLower) =>
        GitSyncScopeValidation.FixedTimeHexEquals(candidateHex, expectedHexLower);

    private static string ComputePlanHash(
        TenantId tenant,
        string commit,
        string? normalizedRepository,
        bool allowEmpty,
        bool removeAll,
        IReadOnlySet<string> retireTokens,
        IReadOnlyList<Work> work)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("kind", "products");
            w.WriteString("tenant", tenant.Value);
            w.WriteString("commit", commit);
            w.WriteString("repository", normalizedRepository ?? string.Empty);
            w.WriteBoolean("allowEmpty", allowEmpty);
            w.WriteBoolean("removeAll", removeAll);

            w.WriteStartArray("retire");
            foreach (var r in retireTokens.OrderBy(static x => x, StringComparer.OrdinalIgnoreCase).ThenBy(static x => x, StringComparer.Ordinal))
            {
                w.WriteStringValue(r.ToLowerInvariant());
            }
            w.WriteEndArray();

            w.WriteStartArray("items");
            foreach (var entry in work
                .OrderBy(static x => x.Item.Schema, StringComparer.Ordinal)
                .ThenBy(static x => x.Item.Name, StringComparer.Ordinal)
                .ThenBy(static x => x.Item.Action))
            {
                w.WriteStartObject();
                w.WriteString("schema", entry.Item.Schema);
                w.WriteString("name", entry.Item.Name);
                w.WriteString("action", entry.Item.Action.ToString());
                w.WriteString("reason", entry.Item.Reason ?? string.Empty);
                w.WriteNumber("existingVersion", entry.Existing?.Version ?? 0);
                w.WriteString("existingStatus", entry.Existing?.Status.ToString() ?? string.Empty);
                w.WriteString("existingDefHash", entry.Existing?.DefinitionHash ?? string.Empty);
                w.WriteString("existingRepo", GetRepository(entry.Existing) ?? string.Empty);
                w.WriteNumber("previousDomainId", entry.PreviousDomainId?.ToString("D").Length ?? 0);
                w.WriteString("previousDomain", entry.PreviousDomainId?.ToString("D") ?? string.Empty);
                w.WriteString("targetDomain", entry.TargetDomain?.Id.ToString("D") ?? string.Empty);
                w.WriteBoolean("domainChanged", entry.DomainChanged);
                w.WriteBoolean("needsProductWrite", entry.NeedsProductWrite);

                if (entry.Put is { } put)
                {
                    w.WriteString("kind", put.Kind.ToString());
                    w.WriteString("definition", put.Definition);
                    w.WriteString("owner", put.OwnerGroupSid?.Value ?? string.Empty);
                    w.WriteString("visibility", put.Visibility?.ToString() ?? string.Empty);
                    w.WriteString("limits", put.Limits is null ? string.Empty : $"{put.Limits.MaxRows}:{put.Limits.MaxBytes}:{put.Limits.MaxRuntimeSeconds}");
                    w.WriteString("rawYamlHash", entry.Entry?.RawYamlHash ?? string.Empty);
                }

                w.WriteStartArray("classify");
                foreach (var c in entry.Classify.OrderBy(static x => x.Column, StringComparer.OrdinalIgnoreCase).ThenBy(static x => x.Column, StringComparer.Ordinal))
                {
                    w.WriteStringValue($"{c.Column}:{c.Class}:{c.Reason}");
                }
                w.WriteEndArray();

                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }

        return Convert.ToHexStringLower(SHA256.HashData(ms.ToArray()));
    }
}
