namespace Autheris.Application.Catalog.Sync;

using System;
using Autheris.Application.Services;
using Autheris.Domain.Model;
using YamlDotNet.RepresentationModel;

internal static partial class HttpApiSyncFileParser
{
    /// <summary>
    /// The credential types without a token endpoint: <c>none</c>, <c>apiKey</c>, <c>basic</c> (or <c>http</c> + <c>scheme: basic</c>, #1924)
    /// and <c>bearer</c> (or <c>http</c> + <c>scheme: bearer</c>); null for every OAuth2 type. A <c>username</c> is accepted only for
    /// <c>basic</c>, and only inside <c>auth</c>.
    /// </summary>
    private static ParsedHttpApiAuth? ParseStaticAuth(string rawType, YamlMappingNode? authNode, YamlMappingNode? oauth2Node, string? secretRef, int index)
    {
        var scheme = authNode is not null ? ReadOptionalString(authNode, "scheme", index)?.Trim() : null;
        var isHttp = string.Equals(rawType, "http", StringComparison.OrdinalIgnoreCase);
        var isBasic = string.Equals(rawType, "basic", StringComparison.OrdinalIgnoreCase) ||
                      (isHttp && string.Equals(scheme, "basic", StringComparison.OrdinalIgnoreCase));
        var isBearer = string.Equals(rawType, "bearer", StringComparison.OrdinalIgnoreCase) ||
                       (isHttp && string.Equals(scheme, "bearer", StringComparison.OrdinalIgnoreCase));
        var isNone = string.Equals(rawType, "none", StringComparison.OrdinalIgnoreCase);
        var isApiKey = string.Equals(rawType, "apiKey", StringComparison.OrdinalIgnoreCase);
        if (!isBasic && !isBearer && !isNone && !isApiKey)
        {
            return null;
        }

        var oauth2Username = oauth2Node is not null ? ReadOptionalString(oauth2Node, "username", index) : null;
        var authUsername = authNode is not null ? ReadOptionalString(authNode, "username", index) : null;
        if (oauth2Username is not null || (authUsername is not null && !isBasic))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.OAuth2Invalid, index, "username is only valid with auth.type oauth2_password or basic.");
        }

        if (isNone)
        {
            if (!string.IsNullOrWhiteSpace(secretRef))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, index, "secretRef must not be set when auth.type is none.");
            }

            return new ParsedHttpApiAuth(HttpAuthMode.None, null, null, null);
        }

        ValidateRequiredSecretRef(secretRef, index);
        if (isApiKey)
        {
            var headerName = (authNode is not null ? ReadOptionalString(authNode, "name", index) ?? ReadOptionalString(authNode, "headerName", index) : null)?.Trim();
            return new ParsedHttpApiAuth(HttpAuthMode.StaticApiKey, string.IsNullOrWhiteSpace(headerName) ? "X-API-KEY" : headerName, secretRef, null);
        }

        return isBasic
            ? ParseBasicAuth(authUsername?.Trim(), secretRef, index)
            : new ParsedHttpApiAuth(HttpAuthMode.ClientCredentials, "Authorization", secretRef, null);
    }

    /// <summary>
    /// <c>auth.type: basic</c>: <c>secretRef</c> holds the password (with <c>auth.username</c>) or <c>user:password</c> (without it).
    /// The user name is not secret; the password never appears in the file (#1924).
    /// </summary>
    private static ParsedHttpApiAuth ParseBasicAuth(string? username, string? secretRef, int index)
    {
        if (username is not null && !HttpBasicCredential.IsValidUsername(username))
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.FieldInvalid,
                index,
                "auth.username must be at most 256 characters without ':' or control characters.");
        }

        return new ParsedHttpApiAuth(HttpAuthMode.Basic, "Authorization", secretRef, null, string.IsNullOrEmpty(username) ? null : username);
    }
}
