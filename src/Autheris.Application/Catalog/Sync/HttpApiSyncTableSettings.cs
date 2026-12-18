namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

/// <summary>
/// #1924 per-table settings of HTTP/REST API Git sync: the <c>queryNames</c> / <c>fixedQuery</c> overrides, the rejection of a required
/// parameter that can never be sent, and the dry-run hint for an operation path that repeats the <c>baseUrl</c> path.
/// </summary>
internal static class HttpApiSyncTableSettings
{
    /// <summary>A required parameter that can never be sent would fail every read; the commit is rejected instead (sanitized detail).</summary>
    internal static void ThrowIfUnsendable(ResolvedOpenApiSchema resolved, string tableName, int openApiFileIndex)
    {
        if (resolved.Extensions?.UnsendableRequiredParameters is { Length: > 0 } unsendable)
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.FieldInvalid,
                openApiFileIndex,
                $"GET '{HttpApiSyncFileParser.SanitizeSchemaKeyForDetail(resolved.PathTemplate)}': required query parameter '{unsendable[0]}' has a name that cannot be sent; declare x-autheris-query-name or tables.{tableName}.queryNames.");
        }
    }

    /// <summary>Applies the <c>tables.&lt;t&gt;.queryNames</c> and <c>fixedQuery</c> overrides; an unmatched wire-name mapping is a warning.</summary>
    internal static IReadOnlyList<HttpEndpointParameter>? ApplyParameterOverrides(
        ResolvedOpenApiSchema resolved,
        ParsedHttpApiTableOverride? tableOverride,
        string tableName,
        string sourceName,
        List<string> warnings)
    {
        if (tableOverride is null || (tableOverride.QueryNames is null && tableOverride.FixedQuery is null))
        {
            return resolved.Parameters;
        }

        var unmatched = new List<string>();
        var applied = HttpEndpointParameterOverrides.Apply(resolved.Parameters, tableOverride.QueryNames, tableOverride.FixedQuery, unmatched);
        foreach (var name in unmatched)
        {
            warnings.Add($"Table configuration 'tables.{tableName}.queryNames.{name}' in source '{sourceName}' did not match a query parameter.");
        }

        return applied;
    }

    /// <summary>
    /// #1924: the request path is the full <c>baseUrl</c> path followed by the OpenAPI path. A path that repeats the base path is reported,
    /// since the prefix would then be sent twice.
    /// </summary>
    internal static void WarnOnRepeatedBasePath(ParsedHttpApiEntry entry, string pathTemplate, bool dryRunHints, List<string> warnings)
    {
        if (!dryRunHints || !Uri.TryCreate(entry.BaseUrl, UriKind.Absolute, out var baseUri))
        {
            return;
        }

        var basePath = baseUri.AbsolutePath.TrimEnd('/');
        if (basePath.Length > 0 &&
            (pathTemplate.StartsWith(basePath + "/", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(pathTemplate, basePath, StringComparison.OrdinalIgnoreCase)))
        {
            warnings.Add($"Path '{HttpApiSyncFileParser.SanitizeSchemaKeyForDetail(pathTemplate)}' in source '{entry.SourceName}' starts with the baseUrl path '{HttpApiSyncFileParser.SanitizeSchemaKeyForDetail(basePath)}'; requests go to baseUrl + path, so the prefix is sent twice.");
        }
    }

    /// <summary>A copy of the Git-owned <paramref name="endpoint"/> that keeps the persisted endpoint id.</summary>
    internal static HttpEndpointDescriptor WithId(HttpEndpointDescriptor endpoint, Guid id)
    {
        return new HttpEndpointDescriptor
        {
            Id = id,
            Name = endpoint.Name,
            BaseUrl = endpoint.BaseUrl,
            PathTemplate = endpoint.PathTemplate,
            Method = endpoint.Method,
            AuthMode = endpoint.AuthMode,
            ApiKeyHeaderName = endpoint.ApiKeyHeaderName,
            ApiKeySecretName = endpoint.ApiKeySecretName,
            OAuth2 = endpoint.OAuth2,
            BasicUsername = endpoint.BasicUsername,
            ForwardHeaders = endpoint.ForwardHeaders,
            BatchType = endpoint.BatchType,
            BatchParamName = endpoint.BatchParamName,
            MaxConcurrentRequests = endpoint.MaxConcurrentRequests,
            Timeout = endpoint.Timeout,
            JsonRootPath = endpoint.JsonRootPath,
            PrimaryKeyField = endpoint.PrimaryKeyField,
            CompleteResponse = endpoint.CompleteResponse,
            ExpectedRows = endpoint.ExpectedRows,
            Pagination = endpoint.Pagination,
            Parameters = endpoint.Parameters,
            PluginSettings = endpoint.PluginSettings,
            PluginSecretRefs = endpoint.PluginSecretRefs
        };
    }

    /// <summary>Whether the #1924 settings of two endpoints are equal (Basic user, complete response, expected rows).</summary>
    internal static bool SettingsEqual(HttpEndpointDescriptor left, HttpEndpointDescriptor right) =>
        string.Equals(left.BasicUsername, right.BasicUsername, StringComparison.Ordinal) &&
        left.CompleteResponse == right.CompleteResponse &&
        left.ExpectedRows == right.ExpectedRows;

    internal static bool ParametersEqual(
        IReadOnlyList<HttpEndpointParameter>? left,
        IReadOnlyList<HttpEndpointParameter>? right)
    {
        var l = left ?? [];
        var r = right ?? [];
        if (l.Count != r.Count)
        {
            return false;
        }

        for (int i = 0; i < l.Count; i++)
        {
            if (l[i] != r[i])
            {
                return false;
            }
        }

        return true;
    }
}
