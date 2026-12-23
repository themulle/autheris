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

    internal static string? NormalizeExplicitDomain(string? domain)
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
        if (!HttpApiSyncPluginTables.IsSyncedTableType(table.Table.DataSourceType) ||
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

    /// <summary>
    /// A source name belongs to the repository that first declared it, because the source's secret namespace is derived from the name. A commit
    /// of another repository may not declare tables under that source other than the ones the owner already has (those are reported as drift).
    /// </summary>
    private static void ValidateSourceOwnership(
        ParsedHttpApiEntry entry,
        string sourceName,
        IReadOnlyList<(string SourceName, TableMetadata Metadata)> desired,
        IEnumerable<TableMetadata> existing,
        string? normalizedRepo)
    {
        var foreignIds = new HashSet<TableIdentifier>();
        foreach (var table in existing)
        {
            var existingSource = TryGetMetaValue(table, ApiSourceMetaKey);
            if (IsGitManaged(table) &&
                existingSource is not null &&
                string.Equals(existingSource, sourceName, StringComparison.OrdinalIgnoreCase) &&
                IsOwnedByDifferentRepository(table, normalizedRepo))
            {
                foreignIds.Add(table.Identifier);
            }
        }

        if (foreignIds.Count > 0 && desired.Any(d => string.Equals(d.SourceName, sourceName, StringComparison.OrdinalIgnoreCase) && !foreignIds.Contains(d.Metadata.Identifier)))
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.RepositoryMismatch,
                entry.MetadataFileIndex,
                $"Source '{sourceName}' belongs to a different repository.");
        }
    }

    internal static bool HasForeignRepositoryOwner(
        IEnumerable<TableMetadata> tables,
        string sourceName,
        string? normalizedRequestRepo)
    {
        foreach (var table in tables)
        {
            if (!HttpApiSyncPluginTables.IsSyncedTableType(table.Table.DataSourceType) ||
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
                        w.WriteString("httpTable", JsonSerializer.Serialize(new { ep.BasicUsername, ep.CompleteResponse, ep.ExpectedRows, ep.Parameters }));
                    }

                    HttpApiSyncPluginTables.WritePlanHash(w, payload);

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
            $"{t.Id:D}|{t.IsActive}|{t.DocumentationSource}|{TryGetMetaValue(existing, ApiSourceMetaKey)}|{TryGetMetaValue(existing, GitRepositoryMetaKey)}|{TryGetMetaValue(existing, DeactivatedByMetaKey)}|{ep?.BaseUrl}|{ep?.PathTemplate}|{ep?.JsonRootPath}|{(int?)ep?.AuthMode}|{ep?.ApiKeySecretName}|{existing.Columns.Count}{HttpApiSyncPluginTables.StateDigestPart(existing)}");
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(payload)));
    }

    private static bool AreEquivalent(TableMetadata existing, TableMetadata candidate)
    {
        var a = existing.Table;
        var b = candidate.Table;

        if (a.IsActive != b.IsActive ||
            (a.IsActive && IsDeactivatedBySync(existing)) ||
            !string.Equals(a.DisplayName, b.DisplayName, StringComparison.Ordinal) ||
            !string.Equals(a.Description, b.Description, StringComparison.Ordinal) ||
            !string.Equals(a.LongDescription, b.LongDescription, StringComparison.Ordinal) ||
            !string.Equals(TryGetMetaValue(existing, ApiSourceMetaKey), TryGetMetaValue(candidate, ApiSourceMetaKey), StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(TryGetMetaValue(existing, GitRepositoryMetaKey), TryGetMetaValue(candidate, GitRepositoryMetaKey), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!TagsEqual(a.Tags, b.Tags) || !EndpointsEqual(a.HttpEndpoint, b.HttpEndpoint) || !HttpApiSyncPluginTables.RoutingEqual(existing, candidate))
        {
            return false;
        }

        if (!ColumnsEqual(existing.Columns, candidate.Columns))
        {
            return false;
        }

        return ClassificationsEqual(existing.ColumnClassifications, candidate.ColumnClassifications) &&
               HttpApiSyncGovernanceDeclarations.MaskingRulesEqual(existing.ColumnMaskingRules, candidate.ColumnMaskingRules);
    }

    private static bool TagsEqual(IReadOnlyList<string>? left, IReadOnlyList<string>? right)
    {
        var l = left ?? Array.Empty<string>();
        var r = right ?? Array.Empty<string>();
        if (l.Count != r.Count)
        {
            return false;
        }

        var set = new HashSet<string>(l, StringComparer.OrdinalIgnoreCase);
        return r.All(set.Contains);
    }

    private static bool EndpointsEqual(HttpEndpointDescriptor? left, HttpEndpointDescriptor? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        return string.Equals(left.Name, right.Name, StringComparison.Ordinal) &&
               string.Equals(left.BaseUrl, right.BaseUrl, StringComparison.Ordinal) &&
               string.Equals(left.PathTemplate, right.PathTemplate, StringComparison.Ordinal) &&
               string.Equals(left.Method, right.Method, StringComparison.OrdinalIgnoreCase) &&
               left.AuthMode == right.AuthMode &&
               string.Equals(left.ApiKeyHeaderName, right.ApiKeyHeaderName, StringComparison.Ordinal) &&
               string.Equals(left.ApiKeySecretName, right.ApiKeySecretName, StringComparison.Ordinal) &&
               Equals(left.OAuth2, right.OAuth2) &&
               string.Equals(left.JsonRootPath, right.JsonRootPath, StringComparison.Ordinal) &&
               HttpApiSyncTableSettings.SettingsEqual(left, right) &&
               Equals(left.Pagination, right.Pagination) &&
               HttpApiSyncTableSettings.ParametersEqual(left.Parameters, right.Parameters);
    }

    private static bool ColumnsEqual(IReadOnlyList<TableColumn> left, IReadOnlyList<TableColumn> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }

        var map = new Dictionary<string, TableColumn>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in left)
        {
            map[col.ColumnName] = col;
        }

        foreach (var col in right)
        {
            if (!map.TryGetValue(col.ColumnName, out var ex))
            {
                return false;
            }

            if (!string.Equals(ex.DataType, col.DataType, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(ex.Description, col.Description, StringComparison.Ordinal) ||
                !string.Equals(ex.LongDescription, col.LongDescription, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ClassificationsEqual(
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> left,
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }

        foreach (var (key, list) in left)
        {
            if (!right.TryGetValue(key, out var other) || list.Count != other.Count)
            {
                return false;
            }
        }

        return true;
    }
}
