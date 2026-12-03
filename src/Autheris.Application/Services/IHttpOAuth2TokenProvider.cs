using System;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

namespace Autheris.Application.Services;

/// <summary>
/// Acquires and caches OAuth2 access tokens for declarative HTTP/REST data sources.
/// </summary>
public interface IHttpOAuth2TokenProvider
{
    /// <summary>
    /// Resolves a valid OAuth2 access token for the given endpoint descriptor.
    /// </summary>
    Task<string> GetAccessTokenAsync(
        HttpEndpointDescriptor descriptor,
        string? tenantId = null,
        bool forceRefresh = false,
        CancellationToken ct = default);

    /// <summary>
    /// Resolves a valid OAuth2 access token for the given endpoint descriptor, binding secret resolution to <paramref name="requiredDomain"/> when provided.
    /// </summary>
    Task<string> GetAccessTokenAsync(
        HttpEndpointDescriptor descriptor,
        string? tenantId,
        bool forceRefresh,
        string? requiredDomain,
        CancellationToken ct = default) =>
        GetAccessTokenAsync(descriptor, tenantId, forceRefresh, ct);
}

/// <summary>
/// Thrown when OAuth2 token acquisition fails. Messages are scrubbed and never contain secrets or tokens.
/// </summary>
public sealed class HttpOAuth2TokenException : InvalidOperationException
{
    public HttpOAuth2TokenException(string message, string? oauthErrorCode = null, int? statusCode = null, Exception? innerException = null)
        : base(message, innerException)
    {
        OAuthErrorCode = oauthErrorCode;
        StatusCode = statusCode;
    }

    public string? OAuthErrorCode { get; }
    public int? StatusCode { get; }
}

/// <summary>
/// Validates OAuth2 token endpoint URLs against HTTPS, user-info, host-allowlist, and outbound egress rules.
/// </summary>
public static class HttpOAuth2TokenUrlPolicy
{
    public static Uri ValidateStatic(
        string? tokenUrl,
        string? upstreamBaseUrl,
        OutboundEgressOptions? egressOptions)
    {
        if (string.IsNullOrWhiteSpace(tokenUrl) ||
            !Uri.TryCreate(tokenUrl.Trim(), UriKind.Absolute, out var tokenUri))
        {
            throw new SecurityException("OAuth2 tokenUrl must be an absolute HTTPS URL.");
        }

        if (!string.Equals(tokenUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new SecurityException("OAuth2 tokenUrl must use the HTTPS scheme.");
        }

        if (!string.IsNullOrEmpty(tokenUri.UserInfo))
        {
            throw new SecurityException("OAuth2 tokenUrl must not contain user info.");
        }

        if (!string.IsNullOrEmpty(tokenUri.Fragment))
        {
            throw new SecurityException("OAuth2 tokenUrl must not contain a URI fragment.");
        }

        var allowlist = EgressAllowlist.Create(egressOptions, EgressIntegrations.OAuth2TokenEndpoints);
        if (!IsTokenHostAllowed(tokenUri, upstreamBaseUrl, allowlist))
        {
            throw new SecurityException(
                "OAuth2 tokenUrl host is not allowed. Either match the data source host or allow the host in Gateway:Egress:TrustedInternalHosts with OAuth2TokenEndpoints in Gateway:Egress:TrustedIntegrations.");
        }

        EgressUrlPolicy.ValidateStatic(tokenUri, isDev: false, enforceHttps: true, allowlist: allowlist);
        return tokenUri;
    }

    public static async Task<Uri> ValidateResolvedAsync(
        string? tokenUrl,
        string? upstreamBaseUrl,
        OutboundEgressOptions? egressOptions,
        CancellationToken ct = default)
    {
        var tokenUri = ValidateStatic(tokenUrl, upstreamBaseUrl, egressOptions);
        var allowlist = EgressAllowlist.Create(egressOptions, EgressIntegrations.OAuth2TokenEndpoints);
        await EgressUrlPolicy.ValidateResolvedAsync(tokenUri, isDev: false, allowlist: allowlist, ct: ct).ConfigureAwait(false);
        return tokenUri;
    }

    public static bool IsTokenHostAllowed(Uri tokenUri, string? upstreamBaseUrl, EgressAllowlist allowlist)
    {
        var tokenHost = EgressAddressRules.NormalizeHost(tokenUri.IdnHost);
        if (allowlist.IsHostTrusted(tokenHost))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(upstreamBaseUrl) &&
            Uri.TryCreate(upstreamBaseUrl, UriKind.Absolute, out var upstreamUri))
        {
            var upstreamHost = EgressAddressRules.NormalizeHost(upstreamUri.IdnHost);
            if (string.Equals(tokenHost, upstreamHost, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
