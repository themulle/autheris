namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.RepresentationModel;

/// <summary>
/// Parses and validates declarative HTTP/REST API Git sync artifacts (<c>&lt;name&gt;.api.yaml</c> paired with
/// <c>&lt;name&gt;.openapi.json</c> or <c>&lt;name&gt;.openapi.yaml</c>). Every input is treated as untrusted:
/// file counts, byte sizes, paths, symlinks, YAML anchors/aliases/tags/depth, unknown keys, plaintext secrets,
/// secret reference namespaces, and outbound egress/OAuth2 URLs are validated fail-closed before any DB access.
/// </summary>
internal static partial class HttpApiSyncFileParser
{
    internal const int MaxFiles = 200;
    internal const int MaxApiFileBytes = 64 * 1024;
    internal const int MaxOpenApiFileBytes = 2 * 1024 * 1024;
    internal const int MaxTotalBytes = 4 * 1024 * 1024;
    internal const int MaxPathLength = 200;
    internal const int MaxApiYamlDepth = 8;
    internal const int MaxOpenApiYamlDepth = 20;
    internal const int MaxTags = 50;
    private const int MaxOAuth2UsernameLength = 256;
    private const int MaxSecretKeyLength = 64;

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,7}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex PathRegex();

    [GeneratedRegex(@"\A[a-z][a-z0-9_-]{0,62}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex SourceNameRegex();

    [GeneratedRegex(@"\A[a-z][a-z0-9_]{0,62}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex SchemaNameRegex();

    internal static bool IsValidTableName(string? tableName) =>
        !string.IsNullOrEmpty(tableName) && SchemaNameRegex().IsMatch(tableName);

    private static readonly HashSet<string> ForbiddenSecretKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "apikey",
        "bearertoken",
        "value",
        "clientsecret",
        "secret",
        "password",
        "token",
        "accesstoken",
        "refreshtoken",
        "privatekey"
    };

    private static readonly HashSet<string> AllowedRootKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "sourceName",
        "domain",
        "schema",
        "baseUrl",
        "auth",
        "oauth2",
        "secretRef",
        "tags",
        "defaultPagination",
        "tables",
        "removeAll"
    };

    private static readonly HashSet<string> AllowedAuthKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "type",
        "scheme",
        "name",
        "headerName",
        "secretRef",
        "tokenUrl",
        "clientId",
        "username",
        "scope",
        "expirySkewSeconds",
        "oauth2"
    };

    private static readonly HashSet<string> AllowedOAuth2Keys = new(StringComparer.OrdinalIgnoreCase)
    {
        "tokenUrl",
        "clientId",
        "username",
        "scope",
        "clientAuthMethod",
        "scheme",
        "expirySkewSeconds",
        "secretRef"
    };

    private static readonly HashSet<string> AllowedPaginationKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "strategy",
        "pageParamName",
        "sizeParamName",
        "defaultPageSize",
        "maxPages",
        "nextCursorJsonPath",
        "nextLinkJsonPath",
        "zeroIndexedPage",
        "enforceSameHost",
        "maxStagedRows",
        "maxStagedBytes"
    };

    public static IReadOnlyList<ParsedHttpApiEntry> Parse(
        IReadOnlyList<HttpApiSyncFile> files,
        OutboundEgressOptions? egressOptions = null)
    {
        ArgumentNullException.ThrowIfNull(files);
        if (files.Count > MaxFiles)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.TooManyFiles);
        }

        long totalBytes = 0;
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var apiFiles = new Dictionary<string, (int Index, HttpApiSyncFile File)>(StringComparer.OrdinalIgnoreCase);
        var openApiFiles = new Dictionary<string, (int Index, HttpApiSyncFile File, bool IsYaml)>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < files.Count; i++)
        {
            var file = files[i] ?? throw new HttpApiSyncRejectedException(HttpApiSyncReasons.PathInvalid, i);
            if (file.IsSymlink)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.Symlink, i);
            }

            var path = file.Path;
            if (string.IsNullOrEmpty(path) ||
                path.Length > MaxPathLength ||
                !PathRegex().IsMatch(path) ||
                path.Contains("..", StringComparison.Ordinal) ||
                !seenPaths.Add(path))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.PathInvalid, i);
            }

            var content = file.Content ?? string.Empty;
            var byteCount = Encoding.UTF8.GetByteCount(content);
            totalBytes += byteCount;
            if (totalBytes > MaxTotalBytes)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.TotalTooLarge, i);
            }

            if (TryStripSuffix(path, ".api.yaml", out var apiStem) || TryStripSuffix(path, ".api.yml", out apiStem))
            {
                if (byteCount > MaxApiFileBytes)
                {
                    throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FileTooLarge, i);
                }

                if (!apiFiles.TryAdd(apiStem, (i, file)))
                {
                    throw new HttpApiSyncRejectedException(HttpApiSyncReasons.DuplicateFile, i);
                }
            }
            else if (TryStripSuffix(path, ".openapi.json", out var specStem))
            {
                if (byteCount > MaxOpenApiFileBytes)
                {
                    throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FileTooLarge, i);
                }

                if (!openApiFiles.TryAdd(specStem, (i, file, false)))
                {
                    throw new HttpApiSyncRejectedException(HttpApiSyncReasons.DuplicateFile, i);
                }
            }
            else if (TryStripSuffix(path, ".openapi.yaml", out specStem) || TryStripSuffix(path, ".openapi.yml", out specStem))
            {
                if (byteCount > MaxOpenApiFileBytes)
                {
                    throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FileTooLarge, i);
                }

                if (!openApiFiles.TryAdd(specStem, (i, file, true)))
                {
                    throw new HttpApiSyncRejectedException(HttpApiSyncReasons.DuplicateFile, i);
                }
            }
            else
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FileType, i);
            }
        }

        // Verify strict 1:1 pairing between metadata and OpenAPI spec files.
        foreach (var (stem, openApi) in openApiFiles)
        {
            if (!apiFiles.ContainsKey(stem))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.UnpairedFile, openApi.Index, "OpenAPI specification has no matching .api.yaml file.");
            }
        }

        var entries = new List<ParsedHttpApiEntry>(apiFiles.Count);
        foreach (var (stem, meta) in apiFiles)
        {
            if (!openApiFiles.TryGetValue(stem, out var openApi))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.UnpairedFile, meta.Index, "API metadata file has no matching .openapi.json or .openapi.yaml file.");
            }

            var openApiJson = LoadOpenApiJson(openApi.File.Content ?? string.Empty, openApi.IsYaml, openApi.Index);
            var parsed = ParseApiMetadata(meta.File.Content ?? string.Empty, meta.Index, openApi.Index, openApiJson, egressOptions);
            entries.Add(parsed);
        }

        return entries;
    }

    private static ParsedHttpApiEntry ParseApiMetadata(
        string content,
        int metaIndex,
        int openApiIndex,
        string openApiJson,
        OutboundEgressOptions? egressOptions)
    {
        ScanYaml(content, metaIndex, MaxApiYamlDepth);
        var root = LoadYamlMapping(content, metaIndex);

        // Fail-closed: scan the entire YAML tree for any forbidden plaintext secret keys first.
        RejectPlaintextSecretKeys(root, metaIndex);
        RejectUnknownKeys(root, AllowedRootKeys, metaIndex);

        var sourceName = ReadOptionalString(root, "sourceName", metaIndex)?.Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(sourceName) || !SourceNameRegex().IsMatch(sourceName))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, metaIndex, "sourceName must match ^[a-z][a-z0-9_-]{0,62}$.");
        }

        var domain = ReadOptionalString(root, "domain", metaIndex)?.Trim();
        if (domain is not null && (string.IsNullOrWhiteSpace(domain) || domain.Contains(':', StringComparison.Ordinal)))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, metaIndex, "domain is invalid.");
        }

        var schema = ReadOptionalString(root, "schema", metaIndex)?.Trim().ToLowerInvariant();
        if (schema is not null && !SchemaNameRegex().IsMatch(schema))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, metaIndex, "schema must match ^[a-z][a-z0-9_]{0,62}$.");
        }

        var baseUrl = ReadOptionalString(root, "baseUrl", metaIndex)?.Trim();
        if (string.IsNullOrWhiteSpace(baseUrl) ||
            !Uri.TryCreate(baseUrl, UriKind.Absolute, out var baseUri) ||
            (baseUri.Scheme != Uri.UriSchemeHttp && baseUri.Scheme != Uri.UriSchemeHttps) ||
            !string.IsNullOrEmpty(baseUri.UserInfo) ||
            !string.IsNullOrEmpty(baseUri.Fragment))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.BaseUrlInvalid, metaIndex, "baseUrl must be an absolute HTTP or HTTPS URL without userinfo or fragment.");
        }

        try
        {
            EgressUrlPolicy.ValidateStatic(baseUri, isDev: false, enforceHttps: false);
        }
        catch (SecurityException ex)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.EgressPolicyViolation, metaIndex, SecretScrubber.Redact(ex.Message));
        }

        var auth = ParseAuth(root, baseUrl, metaIndex, egressOptions);
        var tags = ParseTags(root, metaIndex);
        var defaultPagination = ParsePagination(root, metaIndex);
        var tables = ParseTableOverrides(root, metaIndex);
        var removeAll = ReadOptionalBool(root, "removeAll", metaIndex) ?? false;

        return new ParsedHttpApiEntry(
            MetadataFileIndex: metaIndex,
            OpenApiFileIndex: openApiIndex,
            SourceName: sourceName,
            Domain: domain,
            Schema: schema,
            BaseUrl: baseUrl,
            Auth: auth,
            Tags: tags,
            DefaultPagination: defaultPagination,
            OpenApiJson: openApiJson,
            Tables: tables,
            RemoveAll: removeAll);
    }

    private static ParsedHttpApiAuth ParseAuth(
        YamlMappingNode root,
        string baseUrl,
        int index,
        OutboundEgressOptions? egressOptions)
    {
        var authNode = GetOptionalMapping(root, "auth", index);
        var topOAuth2Node = GetOptionalMapping(root, "oauth2", index);
        var topSecretRef = ReadOptionalString(root, "secretRef", index)?.Trim();

        if (authNode is not null)
        {
            RejectUnknownKeys(authNode, AllowedAuthKeys, index);
        }

        if (topOAuth2Node is not null)
        {
            RejectUnknownKeys(topOAuth2Node, AllowedOAuth2Keys, index);
        }

        var nestedOAuth2Node = authNode is not null ? GetOptionalMapping(authNode, "oauth2", index) : null;
        if (nestedOAuth2Node is not null)
        {
            RejectUnknownKeys(nestedOAuth2Node, AllowedOAuth2Keys, index);
        }

        if (topOAuth2Node is not null && nestedOAuth2Node is not null)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OAuth2Invalid, index, "Specify oauth2 either at root or inside auth, not both.");
        }

        var oauth2Node = nestedOAuth2Node ?? topOAuth2Node;
        var rawType = authNode is not null ? ReadOptionalString(authNode, "type", index)?.Trim() : null;

        if (string.IsNullOrWhiteSpace(rawType))
        {
            if (oauth2Node is not null)
            {
                rawType = "oauth2_client_credentials";
            }
            else if (!string.IsNullOrWhiteSpace(topSecretRef))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, "secretRef requires an explicit auth configuration.");
            }
            else
            {
                return new ParsedHttpApiAuth(HttpAuthMode.None, null, null, null);
            }
        }

        var authSecretRef = authNode is not null ? ReadOptionalString(authNode, "secretRef", index)?.Trim() : null;
        var oauth2SecretRef = oauth2Node is not null ? ReadOptionalString(oauth2Node, "secretRef", index)?.Trim() : null;
        var secretRef = ResolveSingleSecretRef(authSecretRef, oauth2SecretRef, topSecretRef, index);
        var isPasswordGrant = string.Equals(rawType, "oauth2_password", StringComparison.OrdinalIgnoreCase);
        var isBasic = string.Equals(rawType, "basic", StringComparison.OrdinalIgnoreCase) ||
                      (string.Equals(rawType, "http", StringComparison.OrdinalIgnoreCase) &&
                       string.Equals(authNode is not null ? ReadOptionalString(authNode, "scheme", index)?.Trim() : null, "basic", StringComparison.OrdinalIgnoreCase));
        var username = (oauth2Node is not null ? ReadOptionalString(oauth2Node, "username", index) : null)?.Trim()
            ?? (authNode is not null ? ReadOptionalString(authNode, "username", index) : null)?.Trim();
        if (!isPasswordGrant && !(isBasic && oauth2Node is null) && username is not null)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OAuth2Invalid, index, "username is only valid with auth.type oauth2_password or basic.");
        }

        if (string.Equals(rawType, "none", StringComparison.OrdinalIgnoreCase))
        {
            if (!string.IsNullOrWhiteSpace(secretRef))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, "secretRef must not be set when auth.type is none.");
            }

            return new ParsedHttpApiAuth(HttpAuthMode.None, null, null, null);
        }

        if (string.Equals(rawType, "apiKey", StringComparison.OrdinalIgnoreCase))
        {
            ValidateRequiredSecretRef(secretRef, index);
            var headerName = (authNode is not null ? ReadOptionalString(authNode, "name", index) ?? ReadOptionalString(authNode, "headerName", index) : null)?.Trim();
            if (string.IsNullOrWhiteSpace(headerName))
            {
                headerName = "X-API-KEY";
            }

            return new ParsedHttpApiAuth(HttpAuthMode.StaticApiKey, headerName, secretRef, null);
        }

        if (string.Equals(rawType, "basic", StringComparison.OrdinalIgnoreCase) ||
            (string.Equals(rawType, "http", StringComparison.OrdinalIgnoreCase) &&
             string.Equals(authNode is not null ? ReadOptionalString(authNode, "scheme", index)?.Trim() : null, "basic", StringComparison.OrdinalIgnoreCase)))
        {
            return ParseBasicAuth(authNode, secretRef, index);
        }

        if (string.Equals(rawType, "bearer", StringComparison.OrdinalIgnoreCase) ||
            (string.Equals(rawType, "http", StringComparison.OrdinalIgnoreCase) &&
             string.Equals(authNode is not null ? ReadOptionalString(authNode, "scheme", index)?.Trim() : null, "bearer", StringComparison.OrdinalIgnoreCase)))
        {
            ValidateRequiredSecretRef(secretRef, index);
            return new ParsedHttpApiAuth(HttpAuthMode.ClientCredentials, "Authorization", secretRef, null);
        }

        if (isPasswordGrant ||
            string.Equals(rawType, "oauth2", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(rawType, "oauth2_client_credentials", StringComparison.OrdinalIgnoreCase))
        {
            ValidateRequiredSecretRef(secretRef, index);

            var tokenUrl = (oauth2Node is not null ? ReadOptionalString(oauth2Node, "tokenUrl", index) : null)?.Trim()
                ?? (authNode is not null ? ReadOptionalString(authNode, "tokenUrl", index) : null)?.Trim();
            var clientId = (oauth2Node is not null ? ReadOptionalString(oauth2Node, "clientId", index) : null)?.Trim()
                ?? (authNode is not null ? ReadOptionalString(authNode, "clientId", index) : null)?.Trim();
            var scope = (oauth2Node is not null ? ReadOptionalString(oauth2Node, "scope", index) : null)?.Trim()
                ?? (authNode is not null ? ReadOptionalString(authNode, "scope", index) : null)?.Trim();
            var authMethodRaw = (oauth2Node is not null ? ReadOptionalString(oauth2Node, "clientAuthMethod", index) ?? ReadOptionalString(oauth2Node, "scheme", index) : null)?.Trim()
                ?? (authNode is not null ? ReadOptionalString(authNode, "scheme", index) : null)?.Trim();
            var skew = (oauth2Node is not null ? ReadOptionalInt(oauth2Node, "expirySkewSeconds", index) : null)
                ?? (authNode is not null ? ReadOptionalInt(authNode, "expirySkewSeconds", index) : null)
                ?? 60;

            if (string.IsNullOrWhiteSpace(tokenUrl) || string.IsNullOrWhiteSpace(clientId))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.OAuth2Invalid,
                    index,
                    isPasswordGrant
                        ? "OAuth2 password authentication requires tokenUrl and clientId."
                        : "OAuth2 client credentials authentication requires both tokenUrl and clientId.");
            }

            if (isPasswordGrant && (string.IsNullOrWhiteSpace(username) || username.Length > MaxOAuth2UsernameLength || HasControlCharacter(username)))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OAuth2Invalid, index, "OAuth2 password authentication requires a username of at most 256 characters without control characters.");
            }

            if (skew is < 1 or > 3600)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OAuth2Invalid, index, "expirySkewSeconds must be between 1 and 3600.");
            }

            try
            {
                HttpOAuth2TokenUrlPolicy.ValidateStatic(tokenUrl, baseUrl, egressOptions);
            }
            catch (SecurityException ex)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OAuth2Invalid, index, SecretScrubber.Redact(ex.Message));
            }

            var clientAuthMethod = isPasswordGrant
                ? ParsePasswordGrantClientAuthMethod(authMethodRaw, index)
                : string.Equals(authMethodRaw, "client_secret_post", StringComparison.OrdinalIgnoreCase)
                    ? HttpOAuth2ClientAuthMethod.ClientSecretPost
                    : HttpOAuth2ClientAuthMethod.ClientSecretBasic;

            if (isPasswordGrant && clientAuthMethod != HttpOAuth2ClientAuthMethod.None)
            {
                ValidatePasswordGrantClientSecretRef(secretRef!, index);
            }

            var oauth2 = new HttpOAuth2Config(
                TokenUrl: tokenUrl,
                ClientId: clientId,
                Scope: string.IsNullOrWhiteSpace(scope) ? null : scope,
                ClientAuthMethod: clientAuthMethod,
                ExpirySkewSeconds: skew,
                Username: isPasswordGrant ? username : null);

            return new ParsedHttpApiAuth(
                isPasswordGrant ? HttpAuthMode.OAuth2Password : HttpAuthMode.OAuth2ClientCredentials,
                "Authorization",
                secretRef,
                oauth2);
        }

        throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, "Unsupported auth.type.");
    }

    /// <summary>
    /// <c>auth.type: basic</c>: <c>secretRef</c> holds the password (with <c>auth.username</c>) or <c>user:password</c> (without it).
    /// The user name is not secret; the password never appears in the file (SEC-1924-3).
    /// </summary>
    private static ParsedHttpApiAuth ParseBasicAuth(YamlMappingNode? authNode, string? secretRef, int index)
    {
        ValidateRequiredSecretRef(secretRef, index);
        var username = (authNode is not null ? ReadOptionalString(authNode, "username", index) : null)?.Trim();
        if (username is not null && !HttpBasicCredential.IsValidUsername(username))
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.FieldInvalid,
                index,
                "auth.username must be at most 256 characters without ':' or control characters.");
        }

        return new ParsedHttpApiAuth(HttpAuthMode.Basic, "Authorization", secretRef, null, string.IsNullOrEmpty(username) ? null : username);
    }

    private static HttpOAuth2ClientAuthMethod ParsePasswordGrantClientAuthMethod(string? raw, int index)
    {
        if (string.IsNullOrWhiteSpace(raw) || string.Equals(raw, "client_secret_basic", StringComparison.OrdinalIgnoreCase))
        {
            return HttpOAuth2ClientAuthMethod.ClientSecretBasic;
        }

        if (string.Equals(raw, "client_secret_post", StringComparison.OrdinalIgnoreCase))
        {
            return HttpOAuth2ClientAuthMethod.ClientSecretPost;
        }

        if (string.Equals(raw, "none", StringComparison.OrdinalIgnoreCase))
        {
            return HttpOAuth2ClientAuthMethod.None;
        }

        throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OAuth2Invalid, index, "clientAuthMethod must be client_secret_basic, client_secret_post or none.");
    }

    /// <summary>
    /// The client secret of a confidential password-grant client lives next to the password under <c>&lt;secretRef&gt;-client-secret</c>;
    /// the derived reference must itself be a valid datasource reference (it is resolved from a Git-sync key file at most 64 characters long).
    /// </summary>
    private static void ValidatePasswordGrantClientSecretRef(string secretRef, int index)
    {
        var clientSecretRef = DatasourceSecretRefPolicy.PasswordGrantClientSecretRef(secretRef);
        var lastSeparator = clientSecretRef.LastIndexOf(':', StringComparison.Ordinal);
        if (clientSecretRef.Length > DatasourceSecretRefPolicy.MaxRefLength ||
            lastSeparator < 0 ||
            clientSecretRef.Length - lastSeparator - 1 > MaxSecretKeyLength)
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.SecretRefInvalid,
                index,
                "secretRef key is too long for the derived '-client-secret' key (at most 50 characters).");
        }
    }

    private static bool HasControlCharacter(string value)
    {
        foreach (var c in value)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }

    private static string? ResolveSingleSecretRef(string? first, string? second, string? third, int index)
    {
        string? resolved = null;
        foreach (var candidate in new[] { first, second, third })
        {
            if (string.IsNullOrWhiteSpace(candidate))
            {
                continue;
            }

            if (resolved is not null && !string.Equals(resolved, candidate, StringComparison.OrdinalIgnoreCase))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.SecretRefInvalid, index, "Specify secretRef in a single location.");
            }

            resolved = candidate;
        }

        return resolved ?? first ?? second ?? third;
    }

    private static void ValidateRequiredSecretRef(string? secretRef, int index)
    {
        if (string.IsNullOrWhiteSpace(secretRef))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.SecretRefRequired, index, "secretRef is required for authenticated HTTP API definitions.");
        }

        if (!DatasourceSecretRefPolicy.IsInDatasourceNamespace(secretRef))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.SecretRefInvalid, index, "secretRef must be inside the datasource: namespace.");
        }

        try
        {
            DatasourceSecretRefPolicy.ValidateClientRef(secretRef, DatasourceSecretRefPolicy.Namespace);
        }
        catch (ArgumentException)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.SecretRefInvalid, index, "secretRef violates datasource secret namespace policy.");
        }
    }

    private static IReadOnlyList<string> ParseTags(YamlMappingNode root, int index)
    {
        if (!TryGetChild(root, "tags", out var node))
        {
            return Array.Empty<string>();
        }

        if (node is not YamlSequenceNode seq)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, "tags must be a sequence of strings.");
        }

        if (seq.Children.Count > MaxTags)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, "Too many tags.");
        }

        var tags = new List<string>(seq.Children.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var child in seq.Children)
        {
            if (child is not YamlScalarNode scalar || string.IsNullOrWhiteSpace(scalar.Value))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, "Each tag must be a non-empty string.");
            }

            var trimmed = scalar.Value.Trim();
            if (trimmed.Length > 64)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, "Tag exceeds maximum length.");
            }

            if (seen.Add(trimmed))
            {
                tags.Add(trimmed);
            }
        }

        return tags;
    }

    private static HttpPaginationConfig? ParsePagination(YamlMappingNode root, int index)
    {
        var node = GetOptionalMapping(root, "defaultPagination", index);
        return node is null
            ? null
            : ParsePaginationNode(node, "defaultPagination", index, requireStrategy: false);
    }

    private static string LoadOpenApiJson(string content, bool isYaml, int index)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OpenApiInvalid, index, "OpenAPI specification is empty.");
        }

        string json;
        if (isYaml)
        {
            ScanYaml(content, index, MaxOpenApiYamlDepth);
            var rootNode = LoadYamlMapping(content, index);
            json = YamlNodeToJson(rootNode);
        }
        else
        {
            json = content;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OpenApiInvalid, index, "OpenAPI specification root must be a JSON object.");
            }

            ValidateOpenApiSchemaKeys(doc.RootElement, index);
        }
        catch (JsonException)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OpenApiInvalid, index, "OpenAPI specification is not valid JSON.");
        }

        return json;
    }

    private static void ValidateOpenApiSchemaKeys(JsonElement root, int index)
    {
        JsonElement schemasObj = default;
        var hasSchemas =
            (root.TryGetProperty("components", out var components) &&
             components.ValueKind == JsonValueKind.Object &&
             components.TryGetProperty("schemas", out schemasObj) &&
             schemasObj.ValueKind == JsonValueKind.Object) ||
            (root.TryGetProperty("definitions", out schemasObj) &&
             schemasObj.ValueKind == JsonValueKind.Object);

        if (!hasSchemas)
        {
            return;
        }

        foreach (var prop in schemasObj.EnumerateObject())
        {
            var tableName = prop.Name.ToLowerInvariant();
            if (!IsValidTableName(tableName))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.TableNameInvalid,
                    index,
                    $"OpenAPI schema '{SanitizeSchemaKeyForDetail(prop.Name)}' yields an invalid table name; derived table names must match ^[a-z][a-z0-9_]{{0,62}}$.");
            }
        }
    }

    /// <summary>Bounds and neutralises an untrusted schema key before it is echoed in a rejection detail or audit record.</summary>
    internal static string SanitizeSchemaKeyForDetail(string key)
    {
        const int maxLength = 48;
        var length = Math.Min(key.Length, maxLength);
        var chars = new char[length];
        for (var i = 0; i < length; i++)
        {
            var c = key[i];
            chars[i] = c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '_' or '.' or '-' ? c : '?';
        }

        return key.Length > maxLength ? new string(chars) + "..." : new string(chars);
    }

    /// <summary>Refuses anchors, aliases, tags, multiple documents, and excessive nesting before building any YAML object graph.</summary>
    private static void ScanYaml(string content, int index, int maxDepth)
    {
        try
        {
            var parser = new Parser(new StringReader(content));
            var depth = 0;
            var documents = 0;
            while (parser.MoveNext())
            {
                switch (parser.Current)
                {
                    case AnchorAlias:
                        throw new HttpApiSyncRejectedException(HttpApiSyncReasons.YamlUnsafe, index);
                    case DocumentStart when ++documents > 1:
                        throw new HttpApiSyncRejectedException(HttpApiSyncReasons.YamlUnsafe, index);
                    case MappingStart or SequenceStart:
                        if (++depth > maxDepth)
                        {
                            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.YamlUnsafe, index);
                        }

                        break;
                    case MappingEnd or SequenceEnd:
                        depth--;
                        break;
                }

                if (parser.Current is NodeEvent node && (!node.Anchor.IsEmpty || !node.Tag.IsEmpty))
                {
                    throw new HttpApiSyncRejectedException(HttpApiSyncReasons.YamlUnsafe, index);
                }
            }
        }
        catch (YamlException)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.YamlInvalid, index);
        }
    }

    private static YamlMappingNode LoadYamlMapping(string content, int index)
    {
        try
        {
            var stream = new YamlStream();
            stream.Load(new StringReader(content));
            if (stream.Documents.Count != 1 || stream.Documents[0].RootNode is not YamlMappingNode root)
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.YamlInvalid, index);
            }

            return root;
        }
        catch (YamlException)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.YamlInvalid, index);
        }
    }

    private static void RejectPlaintextSecretKeys(YamlNode node, int index)
    {
        switch (node)
        {
            case YamlMappingNode map:
                foreach (var (k, v) in map.Children)
                {
                    if (k is YamlScalarNode scalar && scalar.Value is not null)
                    {
                        var normalized = NormalizeKeyName(scalar.Value);
                        if (ForbiddenSecretKeys.Contains(normalized))
                        {
                            throw new HttpApiSyncRejectedException(
                                HttpApiSyncReasons.PlaintextSecretForbidden,
                                index,
                                "Plaintext secret fields are forbidden in Git-synced API definitions; use secretRef inside datasource: namespace.");
                        }
                    }

                    RejectPlaintextSecretKeys(v, index);
                }

                break;
            case YamlSequenceNode seq:
                foreach (var child in seq.Children)
                {
                    RejectPlaintextSecretKeys(child, index);
                }

                break;
        }
    }

    private static string NormalizeKeyName(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (var ch in raw)
        {
            if (ch is not '_' and not '-' and not ' ')
            {
                sb.Append(char.ToLowerInvariant(ch));
            }
        }

        return sb.ToString();
    }

    private static void RejectUnknownKeys(YamlMappingNode map, HashSet<string> allowed, int index)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, _) in map.Children)
        {
            if (k is not YamlScalarNode scalar || string.IsNullOrWhiteSpace(scalar.Value))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.YamlInvalid, index);
            }

            if (!allowed.Contains(scalar.Value) || !seen.Add(scalar.Value))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.UnknownKey, index);
            }
        }
    }

    private static bool TryGetChild(YamlMappingNode map, string key, out YamlNode value)
    {
        foreach (var (k, v) in map.Children)
        {
            if (k is YamlScalarNode scalar && string.Equals(scalar.Value, key, StringComparison.OrdinalIgnoreCase))
            {
                value = v;
                return true;
            }
        }

        value = null!;
        return false;
    }

    private static YamlMappingNode? GetOptionalMapping(YamlMappingNode map, string key, int index)
    {
        if (!TryGetChild(map, key, out var node))
        {
            return null;
        }

        if (node is YamlScalarNode { Value: null or "" })
        {
            return null;
        }

        return node as YamlMappingNode
            ?? throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{key} must be a mapping.");
    }

    private static string? ReadOptionalString(YamlMappingNode map, string key, int index)
    {
        if (!TryGetChild(map, key, out var node))
        {
            return null;
        }

        if (node is not YamlScalarNode scalar)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{key} must be a scalar string.");
        }

        return scalar.Value;
    }

    private static int? ReadOptionalInt(YamlMappingNode map, string key, int index)
    {
        var raw = ReadOptionalString(map, key, index);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        return int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
            ? parsed
            : throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{key} must be an integer.");
    }

    private static long? ReadOptionalLong(YamlMappingNode map, string key, int index)
    {
        var raw = ReadOptionalString(map, key, index);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        return long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
            ? parsed
            : throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{key} must be an integer.");
    }

    private static bool? ReadOptionalBool(YamlMappingNode map, string key, int index)
    {
        var raw = ReadOptionalString(map, key, index);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        return bool.TryParse(raw, out var parsed)
            ? parsed
            : throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, $"{key} must be a boolean.");
    }

    private static bool TryStripSuffix(string path, string suffix, out string stem)
    {
        if (path.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) && path.Length > suffix.Length)
        {
            stem = path[..^suffix.Length];
            return true;
        }

        stem = string.Empty;
        return false;
    }

    private static string YamlNodeToJson(YamlNode root)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms))
        {
            WriteYamlNode(writer, root);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteYamlNode(Utf8JsonWriter writer, YamlNode node)
    {
        switch (node)
        {
            case YamlMappingNode map:
                writer.WriteStartObject();
                foreach (var (k, v) in map.Children)
                {
                    var key = (k as YamlScalarNode)?.Value ?? string.Empty;
                    writer.WritePropertyName(key);
                    WriteYamlNode(writer, v);
                }

                writer.WriteEndObject();
                break;

            case YamlSequenceNode seq:
                writer.WriteStartArray();
                foreach (var child in seq.Children)
                {
                    WriteYamlNode(writer, child);
                }

                writer.WriteEndArray();
                break;

            case YamlScalarNode scalar:
                if (scalar.Value is null || (scalar.Style == ScalarStyle.Plain && (scalar.Value == "null" || scalar.Value == "~")))
                {
                    writer.WriteNullValue();
                }
                else if (scalar.Style == ScalarStyle.Plain && bool.TryParse(scalar.Value, out var b))
                {
                    writer.WriteBooleanValue(b);
                }
                else if (scalar.Style == ScalarStyle.Plain && long.TryParse(scalar.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l))
                {
                    writer.WriteNumberValue(l);
                }
                else if (scalar.Style == ScalarStyle.Plain && double.TryParse(scalar.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && !double.IsNaN(d) && !double.IsInfinity(d))
                {
                    writer.WriteNumberValue(d);
                }
                else
                {
                    writer.WriteStringValue(scalar.Value);
                }

                break;

            default:
                writer.WriteNullValue();
                break;
        }
    }
}
