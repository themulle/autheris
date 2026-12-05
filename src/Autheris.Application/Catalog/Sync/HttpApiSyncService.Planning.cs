namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Autheris.Application.Common;
using Autheris.Domain.Model;

public sealed partial class HttpApiSyncService
{
    public const string GitRepositoryMetaKey = "git_repository";
    public const string RepositoryDiffersDriftReason = "REPOSITORY_DIFFERS";

    internal static string? NormalizeRepository(string? repository) =>
        GitSyncScopeValidation.TryNormalizeRepository(repository, out var normalized)
            ? normalized
            : throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, detail: "repository identifier is invalid.");

    internal static HashSet<string> ParseRetireTargets(IReadOnlyList<string>? retire)
    {
        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (retire is null || retire.Count == 0)
        {
            return targets;
        }

        if (retire.Count > HttpApiSyncFileParser.MaxFiles)
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.FieldInvalid,
                detail: "Too many retire targets.");
        }

        foreach (var raw in retire)
        {
            if (!GitSyncScopeValidation.TryNormalizeScopeToken(raw, out var trimmed))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    detail: "Each retire target must be a valid non-empty source or repository identifier.");
            }

            targets.Add(trimmed);
        }

        return targets;
    }

    internal static string? NormalizeExplicitDomain(string? domain, HttpApiSyncCaller caller)
    {
        if (domain is null)
        {
            return null;
        }

        var trimmed = domain.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) || trimmed.Contains(':', StringComparison.Ordinal))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, detail: "domain is invalid.");
        }

        if (!caller.IsClusterAdmin && !string.Equals(trimmed, caller.Tenant.Value, StringComparison.OrdinalIgnoreCase))
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.DomainNotAllowed,
                detail: "Sync caller may only manage HTTP APIs in its own tenant domain.");
        }

        return trimmed;
    }

    internal static string? TryGetMetaValue(TableMetadata table, string key) =>
        table.Table.SourceMeta is not null &&
        table.Table.SourceMeta.TryGetValue(key, out var value) &&
        !string.IsNullOrWhiteSpace(value)
            ? value.Trim()
            : null;

    internal static bool IsOwnedByDifferentRepository(TableMetadata existing, string? normalizedRequestRepo)
    {
        var existingRepo = TryGetMetaValue(existing, GitRepositoryMetaKey);
        return existingRepo is not null &&
               !string.Equals(existingRepo, normalizedRequestRepo, StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsOwnedActiveGitHttpTable(
        TableMetadata table,
        string sourceName,
        string? normalizedRequestRepo)
    {
        if (table.Table.DataSourceType != DataSourceType.HttpDeclarative ||
            !table.Table.IsActive ||
            !IsGitManaged(table))
        {
            return false;
        }

        var existingSource = TryGetMetaValue(table, ApiSourceMetaKey);
        if (existingSource is null || !string.Equals(existingSource, sourceName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var existingRepo = TryGetMetaValue(table, GitRepositoryMetaKey);
        return existingRepo is null || string.Equals(existingRepo, normalizedRequestRepo, StringComparison.OrdinalIgnoreCase);
    }

    internal static bool HasForeignRepositoryOwner(
        IEnumerable<TableMetadata> tables,
        string sourceName,
        string? normalizedRequestRepo)
    {
        foreach (var table in tables)
        {
            if (table.Table.DataSourceType != DataSourceType.HttpDeclarative ||
                !table.Table.IsActive ||
                !IsGitManaged(table))
            {
                continue;
            }

            var existingSource = TryGetMetaValue(table, ApiSourceMetaKey);
            if (existingSource is null || !string.Equals(existingSource, sourceName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var existingRepo = TryGetMetaValue(table, GitRepositoryMetaKey);
            if (existingRepo is not null && !string.Equals(existingRepo, normalizedRequestRepo, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool FixedTimeHexEquals(string? candidateHex, string expectedHexLower) =>
        GitSyncScopeValidation.FixedTimeHexEquals(candidateHex, expectedHexLower);

    private static string ComputePlanHash(
        TenantId tenant,
        string commit,
        string? normalizedRepository,
        bool allowEmpty,
        IReadOnlySet<string> retireTargets,
        IReadOnlyList<PlannedWork> work)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("kind", "http_apis");
            w.WriteString("tenant", tenant.Value);
            w.WriteString("commit", commit);
            w.WriteString("repository", normalizedRepository ?? string.Empty);
            w.WriteBoolean("allowEmpty", allowEmpty);

            w.WriteStartArray("retire");
            foreach (var r in retireTargets.OrderBy(static x => x, StringComparer.OrdinalIgnoreCase).ThenBy(static x => x, StringComparer.Ordinal))
            {
                w.WriteStringValue(r.ToLowerInvariant());
            }
            w.WriteEndArray();

            w.WriteStartArray("items");
            foreach (var entry in work
                .OrderBy(static x => x.Item.Domain, StringComparer.Ordinal)
                .ThenBy(static x => x.Item.Schema, StringComparer.Ordinal)
                .ThenBy(static x => x.Item.Name, StringComparer.Ordinal)
                .ThenBy(static x => x.Item.SourceName, StringComparer.Ordinal)
                .ThenBy(static x => x.Item.Action))
            {
                w.WriteStartObject();
                w.WriteString("domain", entry.Item.Domain);
                w.WriteString("schema", entry.Item.Schema);
                w.WriteString("name", entry.Item.Name);
                w.WriteString("sourceName", entry.Item.SourceName);
                w.WriteString("action", entry.Item.Action.ToString());
                w.WriteString("reason", entry.Item.Reason ?? string.Empty);
                w.WriteString("existingDigest", entry.ExistingStateDigest ?? string.Empty);

                if (entry.WritePayload is { } payload)
                {
                    w.WriteBoolean("isActive", payload.Table.IsActive);
                    w.WriteString("displayName", payload.Table.DisplayName);
                    w.WriteString("description", payload.Table.Description ?? string.Empty);
                    w.WriteString("longDescription", payload.Table.LongDescription ?? string.Empty);
                    w.WriteString("apiSource", TryGetMetaValue(payload, ApiSourceMetaKey) ?? string.Empty);
                    w.WriteString("gitRepository", TryGetMetaValue(payload, GitRepositoryMetaKey) ?? string.Empty);
                    w.WriteString("deactivatedBy", TryGetMetaValue(payload, DeactivatedByMetaKey) ?? string.Empty);

                    if (payload.Table.HttpEndpoint is { } ep)
                    {
                        w.WriteString("baseUrl", ep.BaseUrl);
                        w.WriteString("pathTemplate", ep.PathTemplate);
                        w.WriteString("method", ep.Method);
                        w.WriteNumber("authMode", (int)ep.AuthMode);
                        w.WriteString("apiKeyHeader", ep.ApiKeyHeaderName ?? string.Empty);
                        w.WriteString("secretRef", ep.ApiKeySecretName ?? string.Empty);
                        w.WriteString("jsonRootPath", ep.JsonRootPath ?? string.Empty);
                        w.WriteString("oauth2", ep.OAuth2 is null ? string.Empty : JsonSerializer.Serialize(ep.OAuth2));
                        w.WriteString("pagination", ep.Pagination is null ? string.Empty : JsonSerializer.Serialize(ep.Pagination));
                    }

                    w.WriteStartArray("tags");
                    foreach (var tag in (payload.Table.Tags ?? []).OrderBy(static t => t, StringComparer.OrdinalIgnoreCase).ThenBy(static t => t, StringComparer.Ordinal))
                    {
                        w.WriteStringValue(tag);
                    }
                    w.WriteEndArray();

                    w.WriteStartArray("columns");
                    foreach (var col in payload.Columns.OrderBy(static c => c.ColumnName, StringComparer.OrdinalIgnoreCase).ThenBy(static c => c.ColumnName, StringComparer.Ordinal))
                    {
                        w.WriteStringValue($"{col.ColumnName}:{col.DataType}:{col.Description}:{col.LongDescription}");
                    }
                    w.WriteEndArray();
                }

                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }

        return Convert.ToHexStringLower(SHA256.HashData(ms.ToArray()));
    }

    private static string ComputeExistingStateDigest(TableMetadata? existing)
    {
        if (existing is null)
        {
            return "none";
        }

        var t = existing.Table;
        var ep = t.HttpEndpoint;
        var payload = string.Create(
            CultureInfo.InvariantCulture,
            $"{t.Id:D}|{t.IsActive}|{t.DocumentationSource}|{TryGetMetaValue(existing, ApiSourceMetaKey)}|{TryGetMetaValue(existing, GitRepositoryMetaKey)}|{TryGetMetaValue(existing, DeactivatedByMetaKey)}|{ep?.BaseUrl}|{ep?.PathTemplate}|{ep?.JsonRootPath}|{(int?)ep?.AuthMode}|{ep?.ApiKeySecretName}|{existing.Columns.Count}");
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(payload)));
    }
}
