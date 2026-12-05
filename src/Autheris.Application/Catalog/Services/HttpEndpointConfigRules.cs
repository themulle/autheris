namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Model;

/// <summary>
/// Shared fail-closed validation and normalization rules for declarative HTTP endpoint
/// configuration (<see cref="HttpEndpointDescriptor.JsonRootPath"/> and <see cref="HttpPaginationConfig"/>)
/// across OpenAPI ingestion, Git sync (<c>*.api.yaml</c>), and catalog datasource registration.
/// </summary>
internal static partial class HttpEndpointConfigRules
{
    internal const int MaxJsonRootPathLength = 256;
    internal const int MaxJsonRootPathSegments = 16;
    internal const int MaxJsonRootPathSegmentLength = 64;
    internal const int MaxParamNameLength = 64;

    internal const int MinPageSize = 1;
    internal const int MaxPageSize = 10_000;
    internal const int MinMaxPages = 1;
    internal const int MaxMaxPages = 1_000;
    internal const int MinStagedRows = 1;
    internal const int MaxStagedRows = 1_000_000;
    internal const long MinStagedBytes = 1024L;
    internal const long MaxStagedBytes = 524_288_000L;

    [GeneratedRegex(@"^[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,15}\z")]
    private static partial Regex SafeJsonRootPathRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_@-][A-Za-z0-9_@.-]{0,255}\z")]
    private static partial Regex SafeJsonFieldPathRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}\z")]
    private static partial Regex SafeQueryParamRegex();

    private static readonly HashSet<string> ReservedGatewayNames = new(
        DeclarativeHttpDataSourceExecutor.StaticReservedParameterNames,
        StringComparer.OrdinalIgnoreCase);

    internal static bool TryParseStrategy(string? raw, out HttpPaginationStrategy strategy)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            strategy = HttpPaginationStrategy.None;
            return false;
        }

        switch (raw.Trim().ToLowerInvariant())
        {
            case "none":
                strategy = HttpPaginationStrategy.None;
                return true;
            case "offsetlimit":
            case "offset_limit":
            case "offset-limit":
            case "offset":
                strategy = HttpPaginationStrategy.OffsetLimit;
                return true;
            case "page":
            case "pagenumber":
            case "page_number":
            case "page-number":
                strategy = HttpPaginationStrategy.PageNumber;
                return true;
            case "nextlinkurl":
            case "next_link_url":
            case "next-link-url":
            case "nextlink":
            case "next_link":
            case "next-link":
                strategy = HttpPaginationStrategy.NextLinkUrl;
                return true;
            case "cursor":
                strategy = HttpPaginationStrategy.Cursor;
                return true;
            default:
                strategy = HttpPaginationStrategy.None;
                return false;
        }
    }

    internal static (string? PageParamName, string? SizeParamName) ResolveParamNamesForStrategy(
        HttpPaginationStrategy strategy,
        string? pageParamName,
        string? sizeParamName) => strategy switch
    {
        HttpPaginationStrategy.OffsetLimit => (pageParamName ?? "offset", sizeParamName ?? "limit"),
        HttpPaginationStrategy.PageNumber => (pageParamName ?? "page", sizeParamName ?? "size"),
        HttpPaginationStrategy.Cursor => (pageParamName ?? "cursor", sizeParamName),
        HttpPaginationStrategy.NextLinkUrl => (pageParamName, sizeParamName),
        HttpPaginationStrategy.None => (null, null),
        _ => (pageParamName, sizeParamName)
    };

    internal static IReadOnlyList<HttpEndpointParameter> FilterOperationParameters(
        IReadOnlyList<HttpEndpointParameter>? rawParameters,
        string? pathTemplate,
        HttpPaginationConfig? effectivePagination,
        string? tenantIdQueryParam = null,
        string? tenantIdHeaderName = null,
        string? apiKeyHeaderName = null,
        string? batchParamName = null) =>
        HttpEndpointParameterRules.FilterParameters(
            rawParameters,
            pathTemplate,
            NormalizeEffectivePagination(effectivePagination),
            tenantIdQueryParam,
            tenantIdHeaderName,
            apiKeyHeaderName,
            batchParamName);

    internal static HttpPaginationConfig? NormalizeEffectivePagination(HttpPaginationConfig? config) =>
        config is null || config.Strategy == HttpPaginationStrategy.None ? null : config;

    internal static bool TryValidateJsonRootPath(string? raw, out string? normalized, out string? error)
    {
        normalized = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            error = "jsonRootPath must be a non-empty dot-separated property path.";
            return false;
        }

        var trimmed = raw.Trim();
        if (!string.Equals(trimmed, raw, StringComparison.Ordinal))
        {
            error = "jsonRootPath must not contain leading or trailing whitespace.";
            return false;
        }

        if (trimmed.Length > MaxJsonRootPathLength ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            !SafeJsonRootPathRegex().IsMatch(trimmed))
        {
            error = "jsonRootPath contains invalid characters or exceeds length/segment limits.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    internal static bool TryValidateJsonFieldPath(string? raw, string fieldName, out string? normalized, out string? error)
    {
        normalized = null;
        if (raw is null)
        {
            error = null;
            return true;
        }

        if (string.IsNullOrWhiteSpace(raw))
        {
            error = $"{fieldName} must not be empty or whitespace.";
            return false;
        }

        var trimmed = raw.Trim();
        if (!string.Equals(trimmed, raw, StringComparison.Ordinal) ||
            trimmed.Length > MaxJsonRootPathLength ||
            trimmed.StartsWith(".", StringComparison.Ordinal) ||
            trimmed.EndsWith(".", StringComparison.Ordinal) ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            !SafeJsonFieldPathRegex().IsMatch(trimmed))
        {
            error = $"{fieldName} contains invalid path characters or exceeds limits.";
            return false;
        }

        var segments = trimmed.Split('.');
        if (segments.Length > MaxJsonRootPathSegments || segments.Any(static s => s.Length is 0 or > MaxJsonRootPathSegmentLength))
        {
            error = $"{fieldName} exceeds segment count or length limits.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    internal static bool TryValidateQueryParamName(string? raw, string fieldName, out string? normalized, out string? error)
    {
        normalized = null;
        if (raw is null)
        {
            error = null;
            return true;
        }

        if (string.IsNullOrWhiteSpace(raw))
        {
            error = $"{fieldName} must not be empty or whitespace.";
            return false;
        }

        var trimmed = raw.Trim();
        if (!string.Equals(trimmed, raw, StringComparison.Ordinal) ||
            trimmed.Length > MaxParamNameLength ||
            trimmed.StartsWith(".", StringComparison.Ordinal) ||
            trimmed.EndsWith(".", StringComparison.Ordinal) ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            !SafeQueryParamRegex().IsMatch(trimmed))
        {
            error = $"{fieldName} contains unsafe characters or exceeds {MaxParamNameLength} characters.";
            return false;
        }

        var bare = trimmed.EndsWith("[]", StringComparison.Ordinal) ? trimmed[..^2] : trimmed;
        if (ReservedGatewayNames.Contains(bare))
        {
            error = $"{fieldName} '{trimmed}' collides with a gateway-reserved parameter name.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    internal static bool AreLimitsInRange(int defaultPageSize, int maxPages, int maxStagedRows, long maxStagedBytes) =>
        defaultPageSize is >= MinPageSize and <= MaxPageSize &&
        maxPages is >= MinMaxPages and <= MaxMaxPages &&
        maxStagedRows is >= MinStagedRows and <= MaxStagedRows &&
        maxStagedBytes is >= MinStagedBytes and <= MaxStagedBytes;

    internal static bool TryValidatePaginationConfig(
        HttpPaginationConfig config,
        bool requireSameHost,
        out HttpPaginationConfig? normalized,
        out string? error)
    {
        normalized = null;
        if (!Enum.IsDefined(config.Strategy))
        {
            error = $"Unsupported pagination strategy '{config.Strategy}'.";
            return false;
        }

        if (!AreLimitsInRange(config.DefaultPageSize, config.MaxPages, config.MaxStagedRows, config.MaxStagedBytes))
        {
            error = "Pagination limits are out of allowed bounds.";
            return false;
        }

        if (requireSameHost && !config.EnforceSameHost)
        {
            error = "Pagination enforceSameHost must remain true.";
            return false;
        }

        if (!TryValidateQueryParamName(config.PageParamName, "pageParamName", out var pageParam, out error) ||
            !TryValidateQueryParamName(config.SizeParamName, "sizeParamName", out var sizeParam, out error) ||
            !TryValidateJsonFieldPath(config.NextCursorJsonPath, "nextCursorJsonPath", out var cursorPath, out error) ||
            !TryValidateJsonFieldPath(config.NextLinkJsonPath, "nextLinkJsonPath", out var nextLinkPath, out error))
        {
            return false;
        }

        if (config.Strategy == HttpPaginationStrategy.None)
        {
            normalized = new HttpPaginationConfig(
                Strategy: HttpPaginationStrategy.None,
                PageParamName: null,
                SizeParamName: null,
                ZeroIndexedPage: false,
                DefaultPageSize: config.DefaultPageSize,
                MaxPages: config.MaxPages,
                NextCursorJsonPath: null,
                NextLinkJsonPath: null,
                EnforceSameHost: requireSameHost || config.EnforceSameHost,
                MaxStagedRows: config.MaxStagedRows,
                MaxStagedBytes: config.MaxStagedBytes);
            error = null;
            return true;
        }

        var (effectivePage, effectiveSize) = ResolveParamNamesForStrategy(config.Strategy, pageParam, sizeParam);
        normalized = config with
        {
            PageParamName = effectivePage,
            SizeParamName = effectiveSize,
            NextCursorJsonPath = cursorPath,
            NextLinkJsonPath = nextLinkPath,
            EnforceSameHost = requireSameHost ? true : config.EnforceSameHost
        };
        error = null;
        return true;
    }

    internal static bool TryBuildIngestionHttpOptions(
        DatasourceRegistrationRequest request,
        out OpenApiIngestionHttpOptions? options,
        out string? error)
    {
        if (request.JsonRootPath is null &&
            request.Pagination is null &&
            (request.Tables is null || request.Tables.Count == 0))
        {
            options = null;
            error = null;
            return true;
        }

        Dictionary<string, OpenApiHttpTableOverride>? overrides = null;
        if (request.Tables is { Count: > 0 })
        {
            overrides = new Dictionary<string, OpenApiHttpTableOverride>(StringComparer.OrdinalIgnoreCase);
            foreach (var (key, tableCfg) in request.Tables)
            {
                if (string.IsNullOrWhiteSpace(key))
                {
                    options = null;
                    error = "Table configuration key must not be empty.";
                    return false;
                }

                var trimmedKey = key.Trim();
                if (!overrides.TryAdd(trimmedKey, new OpenApiHttpTableOverride(tableCfg?.JsonRootPath, tableCfg?.Pagination)))
                {
                    options = null;
                    error = $"Duplicate HTTP table configuration key '{trimmedKey}'.";
                    return false;
                }
            }
        }

        var candidate = new OpenApiIngestionHttpOptions(
            DefaultJsonRootPath: request.JsonRootPath,
            DefaultPagination: request.Pagination,
            TableOverrides: overrides);

        if (!TryValidateHttpOptions(candidate, out _, out _, out _, out error))
        {
            options = null;
            return false;
        }

        options = candidate;
        return true;
    }

    internal static bool TryValidateHttpOptions(
        OpenApiIngestionHttpOptions? options,
        out string? defaultJsonRootPath,
        out HttpPaginationConfig? defaultPagination,
        out Dictionary<string, OpenApiHttpTableOverride>? validatedOverrides,
        out string? error)
    {
        defaultJsonRootPath = null;
        defaultPagination = null;
        validatedOverrides = null;
        error = null;

        if (options is null)
        {
            return true;
        }

        if (options.DefaultJsonRootPath is not null &&
            !TryValidateJsonRootPath(options.DefaultJsonRootPath, out defaultJsonRootPath, out error))
        {
            return false;
        }

        if (options.DefaultPagination is not null &&
            !TryValidatePaginationConfig(options.DefaultPagination, requireSameHost: true, out defaultPagination, out error))
        {
            return false;
        }

        if (options.TableOverrides is { Count: > 0 })
        {
            validatedOverrides = new Dictionary<string, OpenApiHttpTableOverride>(StringComparer.OrdinalIgnoreCase);
            foreach (var (rawKey, rawOverride) in options.TableOverrides)
            {
                if (string.IsNullOrWhiteSpace(rawKey))
                {
                    error = "HTTP table override key must not be empty.";
                    return false;
                }

                var key = rawKey.Trim();
                string? jsonRoot = null;
                if (rawOverride.JsonRootPath is not null &&
                    !TryValidateJsonRootPath(rawOverride.JsonRootPath, out jsonRoot, out error))
                {
                    return false;
                }

                HttpPaginationConfig? pag = null;
                if (rawOverride.Pagination is not null &&
                    !TryValidatePaginationConfig(rawOverride.Pagination, requireSameHost: true, out pag, out error))
                {
                    return false;
                }

                if (!validatedOverrides.TryAdd(key, new OpenApiHttpTableOverride(jsonRoot, pag)))
                {
                    error = $"Duplicate HTTP table override key '{key}'.";
                    return false;
                }
            }
        }

        return true;
    }
}
