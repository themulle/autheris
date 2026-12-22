using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Application.Services;

/// <summary>
/// Acquires and caches OAuth2 access tokens per data source (client credentials grant, or the opt-in resource owner password grant
/// with refresh-token reuse) with single-flight refresh, failure backoff, and strict outbound egress/secret-namespace enforcement.
/// </summary>
public sealed partial class HttpOAuth2TokenProvider : IHttpOAuth2TokenProvider, ISecretChangeListener, IDisposable
{
    public const string HttpClientName = "DeclarativeHttpOAuth2Token";

    private const int MaxCacheEntries = 1_000;
    private const int MaxTokenResponseBytes = 64 * 1024;
    private const int DefaultExpiresInSeconds = 300;
    private const int MaxExpiresInSeconds = 86_400;
    private const int MinExpirySkewSeconds = 5;
    private const int MaxExpirySkewSeconds = 300;
    private const int MaxBackoffSeconds = 30;
    private const int MaxRefreshTokenLength = 16 * 1024;
    private static readonly TimeSpan TokenRequestTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan MinForceRefreshInterval = TimeSpan.FromSeconds(5);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<HttpOAuth2TokenProvider> _logger;
    private readonly IKeyVaultSecretProvider? _secretProvider;
    private readonly IOptions<GatewayOptions>? _gatewayOptions;
    private readonly IHostEnvironment? _environment;
    private readonly TimeProvider _timeProvider;
    private readonly Func<Uri, EgressAllowlist, CancellationToken, Task> _resolvedUrlValidator;

    private readonly ConcurrentDictionary<string, CachedTokenEntry> _cache = new(StringComparer.Ordinal);
    private readonly object _stateGate = new();
    private readonly Dictionary<string, KeyLock> _locks = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, RetryCooldownEntry> _backoffs = new(StringComparer.Ordinal);
    private bool _disposed;

    // Bumped, under _invalidationGate, by every secret invalidation. A token request remembers the value it started with and is only stored
    // (together with its refresh token and backoff bookkeeping) when no invalidation happened since, so a request that began with a
    // replaced secret never repopulates the cache.
    private readonly object _invalidationGate = new();
    private long _invalidationGeneration;

    private sealed class KeyLock
    {
        public SemaphoreSlim Semaphore { get; } = new(1, 1);
        public int RefCount;
    }

    private sealed record CachedTokenEntry(
        string AccessToken,
        DateTimeOffset RefreshAfterUtc,
        DateTimeOffset AcquiredAtUtc,
        DateTimeOffset? LastForcedRefreshUtc = null,
        string? RefreshToken = null)
    {
        // Never render token values, not even in debugger or diagnostic output.
        public override string ToString() => nameof(CachedTokenEntry);
    }
    private sealed record RetryCooldownEntry(int ConsecutiveFailures, DateTimeOffset NextRetryAllowedUtc);

    [GeneratedRegex("^[A-Za-z0-9_.-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeOAuthErrorCodePattern();

    public HttpOAuth2TokenProvider(
        IHttpClientFactory httpClientFactory,
        ILogger<HttpOAuth2TokenProvider> logger,
        IKeyVaultSecretProvider? secretProvider = null,
        IOptions<GatewayOptions>? gatewayOptions = null,
        IHostEnvironment? environment = null,
        TimeProvider? timeProvider = null)
        : this(
            httpClientFactory,
            logger,
            secretProvider,
            gatewayOptions,
            environment,
            timeProvider,
            static (uri, allowlist, ct) => EgressUrlPolicy.ValidateResolvedAsync(uri, isDev: false, allowlist: allowlist, ct: ct))
    {
    }

    internal HttpOAuth2TokenProvider(
        IHttpClientFactory httpClientFactory,
        ILogger<HttpOAuth2TokenProvider> logger,
        IKeyVaultSecretProvider? secretProvider,
        IOptions<GatewayOptions>? gatewayOptions,
        IHostEnvironment? environment,
        TimeProvider? timeProvider,
        Func<Uri, EgressAllowlist, CancellationToken, Task> resolvedUrlValidator)
    {
        _httpClientFactory = httpClientFactory;
        _logger = logger;
        _secretProvider = secretProvider;
        _gatewayOptions = gatewayOptions;
        _environment = environment;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _resolvedUrlValidator = resolvedUrlValidator;
    }

    public Task<string> GetAccessTokenAsync(
        HttpEndpointDescriptor descriptor,
        bool forceRefresh = false,
        CancellationToken ct = default) =>
        GetAccessTokenAsync(descriptor, forceRefresh, requiredDomain: null, ct);

    public async Task<string> GetAccessTokenAsync(
        HttpEndpointDescriptor descriptor,
        bool forceRefresh,
        string? requiredDomain,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(descriptor);

        var oauth2 = descriptor.OAuth2
            ?? throw new SecurityException("Declarative HTTP OAuth2 configuration is missing (fail-closed).");

        if (string.IsNullOrWhiteSpace(oauth2.ClientId))
        {
            throw new SecurityException("Declarative HTTP OAuth2 clientId is missing (fail-closed).");
        }

        var isPasswordGrant = descriptor.AuthMode == HttpAuthMode.OAuth2Password;
        if (string.IsNullOrWhiteSpace(descriptor.ApiKeySecretName))
        {
            throw new SecurityException(isPasswordGrant
                ? "Declarative HTTP OAuth2 password reference is missing (fail-closed)."
                : "Declarative HTTP OAuth2 client secret reference is missing (fail-closed).");
        }

        if (isPasswordGrant && string.IsNullOrWhiteSpace(oauth2.Username))
        {
            throw new SecurityException("Declarative HTTP OAuth2 username is missing (fail-closed).");
        }

        if (!isPasswordGrant && oauth2.ClientAuthMethod == HttpOAuth2ClientAuthMethod.None)
        {
            throw new SecurityException("Declarative HTTP OAuth2 client credentials require client authentication (fail-closed).");
        }

        var egressOptions = _gatewayOptions?.Value.Egress;
        var tokenUri = HttpOAuth2TokenUrlPolicy.ValidateStatic(oauth2.TokenUrl, descriptor.BaseUrl, egressOptions);
        var cacheKey = BuildCacheKey(descriptor, oauth2, requiredDomain);
        var requestStartedAt = _timeProvider.GetUtcNow();

        if (!forceRefresh &&
            _cache.TryGetValue(cacheKey, out var cached) &&
            requestStartedAt < cached.RefreshAfterUtc)
        {
            return cached.AccessToken;
        }

        var keyLock = AcquireKeyLock(cacheKey);
        var acquiredLock = false;
        try
        {
            await keyLock.Semaphore.WaitAsync(ct).ConfigureAwait(false);
            acquiredLock = true;

            long generation = ReadInvalidationGeneration();
            var now = _timeProvider.GetUtcNow();
            if (_cache.TryGetValue(cacheKey, out var current))
            {
                if (!forceRefresh && now < current.RefreshAfterUtc)
                {
                    return current.AccessToken;
                }

                // Another concurrent caller already forced a refresh after this call began, or cooldown is still active.
                if (forceRefresh &&
                    ((current.AcquiredAtUtc > requestStartedAt && now < current.RefreshAfterUtc) ||
                     (current.LastForcedRefreshUtc is { } lastForced && now < lastForced.Add(MinForceRefreshInterval))))
                {
                    return current.AccessToken;
                }
            }

            if (_backoffs.TryGetValue(cacheKey, out var backoff) &&
                now < backoff.NextRetryAllowedUtc)
            {
                throw new HttpOAuth2TokenException(
                    "OAuth2 token endpoint is temporarily in failure backoff; retry later.");
            }

            try
            {
                var allowlist = EgressAllowlist.Create(egressOptions, EgressIntegrations.OAuth2TokenEndpoints);
                await _resolvedUrlValidator(tokenUri, allowlist, ct).ConfigureAwait(false);

                var acquired = isPasswordGrant
                    ? await AcquirePasswordGrantTokenAsync(tokenUri, descriptor, oauth2, requiredDomain, cacheKey, current?.RefreshToken, ct).ConfigureAwait(false)
                    : await RequestTokenAsync(
                        tokenUri,
                        oauth2,
                        [new("grant_type", "client_credentials"), .. ScopeField(oauth2)],
                        ResolveSecret(descriptor.ApiKeySecretName, requiredDomain, "declarative HTTP OAuth2 client secret"),
                        ct).ConfigureAwait(false);
                if (forceRefresh)
                {
                    acquired = acquired with { LastForcedRefreshUtc = _timeProvider.GetUtcNow() };
                }

                TryStoreAcquired(cacheKey, acquired, generation);
                return acquired.AccessToken;
            }
            catch (HttpOAuth2TokenException)
            {
                RecordFailureBackoff(cacheKey, generation);
                throw;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (SecurityException)
            {
                throw;
            }
            catch (Exception ex)
            {
                RecordFailureBackoff(cacheKey, generation);
                _logger.LogWarning(
                    "Declarative HTTP OAuth2 token acquisition failed for endpoint {EndpointName} ({ExceptionType}).",
                    LogSanitizer.Sanitize(descriptor.Name),
                    ex.GetType().Name);
                throw new HttpOAuth2TokenException(
                    SecretScrubber.Redact($"OAuth2 token request failed ({ex.GetType().Name})."),
                    innerException: null);
            }
        }
        finally
        {
            if (acquiredLock)
            {
                keyLock.Semaphore.Release();
            }

            ReleaseKeyLock(cacheKey, keyLock);
        }
    }

    /// <summary>
    /// Password grant: a cached refresh token is tried first; if the token endpoint rejects it (or answers with an unusable payload),
    /// the cache entry is dropped and the password grant runs exactly once. Security failures (egress, redirect) never fall back.
    /// </summary>
    private async Task<CachedTokenEntry> AcquirePasswordGrantTokenAsync(
        Uri tokenUri,
        HttpEndpointDescriptor descriptor,
        HttpOAuth2Config oauth2,
        string? requiredDomain,
        string cacheKey,
        string? refreshToken,
        CancellationToken ct)
    {
        var passwordRef = descriptor.ApiKeySecretName!;
        var clientSecret = oauth2.ClientAuthMethod == HttpOAuth2ClientAuthMethod.None
            ? null
            : ResolveSecret(DatasourceSecretRefPolicy.PasswordGrantClientSecretRef(passwordRef), requiredDomain, "declarative HTTP OAuth2 client secret");

        if (!string.IsNullOrEmpty(refreshToken))
        {
            try
            {
                var refreshed = await RequestTokenAsync(
                    tokenUri,
                    oauth2,
                    [new("grant_type", "refresh_token"), new("refresh_token", refreshToken)],
                    clientSecret,
                    ct).ConfigureAwait(false);

                // RFC 6749 section 6: without a new refresh token the client keeps using the previous one.
                return refreshed.RefreshToken is null ? refreshed with { RefreshToken = refreshToken } : refreshed;
            }
            catch (Exception ex) when (ex is HttpOAuth2TokenException or JsonException)
            {
                _cache.TryRemove(cacheKey, out _);
                _logger.LogInformation(
                    "Declarative HTTP OAuth2 refresh token was not accepted for endpoint {EndpointName} ({ExceptionType}); falling back to the password grant.",
                    LogSanitizer.Sanitize(descriptor.Name),
                    ex.GetType().Name);
            }
        }

        var password = ResolveSecret(passwordRef, requiredDomain, "declarative HTTP OAuth2 user password");
        return await RequestTokenAsync(
            tokenUri,
            oauth2,
            [
                new("grant_type", "password"),
                new("username", oauth2.Username!.Trim()),
                new("password", password),
                .. ScopeField(oauth2)
            ],
            clientSecret,
            ct).ConfigureAwait(false);
    }

    private static IEnumerable<KeyValuePair<string, string>> ScopeField(HttpOAuth2Config oauth2) =>
        string.IsNullOrWhiteSpace(oauth2.Scope) ? [] : [new("scope", oauth2.Scope.Trim())];

    private async Task<CachedTokenEntry> RequestTokenAsync(
        Uri tokenUri,
        HttpOAuth2Config oauth2,
        List<KeyValuePair<string, string>> formFields,
        string? clientSecret,
        CancellationToken ct)
    {
        if (oauth2.ClientAuthMethod != HttpOAuth2ClientAuthMethod.None && string.IsNullOrEmpty(clientSecret))
        {
            throw new SecurityException("The declarative HTTP OAuth2 client secret could not be resolved (fail-closed).");
        }

        if (oauth2.ClientAuthMethod == HttpOAuth2ClientAuthMethod.ClientSecretPost)
        {
            formFields.Add(new("client_id", oauth2.ClientId));
            formFields.Add(new("client_secret", clientSecret!));
        }
        else if (oauth2.ClientAuthMethod == HttpOAuth2ClientAuthMethod.None)
        {
            formFields.Add(new("client_id", oauth2.ClientId));
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, tokenUri)
        {
            Content = new FormUrlEncodedContent(formFields)
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        if (oauth2.ClientAuthMethod == HttpOAuth2ClientAuthMethod.ClientSecretBasic)
        {
            var encodedCredentials = Convert.ToBase64String(
                Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(oauth2.ClientId)}:{Uri.EscapeDataString(clientSecret!)}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", encodedCredentials);
        }

        var client = _httpClientFactory.CreateClient(HttpClientName);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TokenRequestTimeout);

        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new HttpOAuth2TokenException("OAuth2 token request timed out.");
        }

        using (response)
        {
            if (IsRedirect(response.StatusCode))
            {
                throw new SecurityException("OAuth2 token endpoint returned an HTTP redirect, which is not permitted.");
            }

            var body = await ReadBoundedUtf8Async(response.Content, MaxTokenResponseBytes, timeoutCts.Token)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                var errorCode = TryExtractSafeErrorCode(body);
                var status = (int)response.StatusCode;
                var msg = errorCode != null
                    ? $"OAuth2 token endpoint rejected the request (HTTP {status}, error '{errorCode}')."
                    : $"OAuth2 token endpoint rejected the request (HTTP {status}).";
                throw new HttpOAuth2TokenException(msg, oauthErrorCode: errorCode, statusCode: status);
            }

            return ParseTokenResponse(body, oauth2.ExpirySkewSeconds);
        }
    }

    private CachedTokenEntry ParseTokenResponse(string jsonBody, int configuredSkewSeconds)
    {
        if (string.IsNullOrWhiteSpace(jsonBody))
        {
            throw new HttpOAuth2TokenException("OAuth2 token endpoint returned an empty response.");
        }

        using JsonDocument doc = JsonDocument.Parse(jsonBody);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new HttpOAuth2TokenException("OAuth2 token endpoint returned a non-object JSON payload.");
        }

        if (!doc.RootElement.TryGetProperty("access_token", out var tokenProp) ||
            tokenProp.ValueKind != JsonValueKind.String)
        {
            throw new HttpOAuth2TokenException("OAuth2 token response did not include an access_token string.");
        }

        var accessToken = tokenProp.GetString()?.Trim();
        if (string.IsNullOrWhiteSpace(accessToken) ||
            accessToken.Contains('\r', StringComparison.Ordinal) ||
            accessToken.Contains('\n', StringComparison.Ordinal))
        {
            throw new HttpOAuth2TokenException("OAuth2 token response contained an invalid access_token.");
        }

        var expiresInSeconds = DefaultExpiresInSeconds;
        if (doc.RootElement.TryGetProperty("expires_in", out var expProp))
        {
            if (expProp.ValueKind == JsonValueKind.Number && expProp.TryGetInt32(out var parsedExp) && parsedExp > 0)
            {
                expiresInSeconds = parsedExp;
            }
            else if (expProp.ValueKind == JsonValueKind.String &&
                     int.TryParse(expProp.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedStrExp) &&
                     parsedStrExp > 0)
            {
                expiresInSeconds = parsedStrExp;
            }
        }

        expiresInSeconds = Math.Clamp(expiresInSeconds, 1, MaxExpiresInSeconds);
        var skew = Math.Clamp(configuredSkewSeconds, MinExpirySkewSeconds, MaxExpirySkewSeconds);
        var effectiveSkew = Math.Min(skew, expiresInSeconds / 2);
        var effectiveLifetimeSeconds = Math.Max(1, expiresInSeconds - effectiveSkew);
        string? refreshToken = null;
        if (doc.RootElement.TryGetProperty("refresh_token", out var refreshProp) && refreshProp.ValueKind == JsonValueKind.String)
        {
            refreshToken = refreshProp.GetString()?.Trim();
            if (string.IsNullOrEmpty(refreshToken) || refreshToken.Length > MaxRefreshTokenLength || refreshToken.Any(char.IsControl))
            {
                refreshToken = null;
            }
        }

        var now = _timeProvider.GetUtcNow();
        return new CachedTokenEntry(accessToken, now.AddSeconds(effectiveLifetimeSeconds), now, RefreshToken: refreshToken);
    }

    private string ResolveSecret(string secretRef, string? requiredDomain, string purpose)
    {
        if (!string.IsNullOrWhiteSpace(requiredDomain))
        {
            try
            {
                DatasourceSecretRefPolicy.ValidateClientRef(secretRef, DatasourceSecretRefPolicy.DomainPrefix(requiredDomain.Trim()));
            }
            catch (ArgumentException ex)
            {
                throw new SecurityException("The declarative HTTP OAuth2 credential reference is outside the datasource's own domain secret namespace (fail-closed).", ex);
            }
        }
        else if (!DatasourceSecretRefPolicy.IsInDatasourceNamespace(secretRef))
        {
            throw new SecurityException("The declarative HTTP OAuth2 credential reference is outside the datasource secret namespace (fail-closed).");
        }

        return SecretReferenceResolver.Resolve(
                   _secretProvider,
                   secretRef,
                   _environment,
                   allowPlaintextInDevelopment: true,
                   _logger,
                   purpose)
               ?? throw new SecurityException($"The {purpose} could not be resolved (fail-closed).");
    }

    private KeyLock AcquireKeyLock(string cacheKey)
    {
        lock (_stateGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_locks.TryGetValue(cacheKey, out var entry))
            {
                entry = new KeyLock();
                _locks[cacheKey] = entry;
            }

            entry.RefCount++;
            return entry;
        }
    }

    private void ReleaseKeyLock(string cacheKey, KeyLock entry)
    {
        SemaphoreSlim? toDispose = null;
        lock (_stateGate)
        {
            entry.RefCount--;
            if (entry.RefCount <= 0 && _locks.TryGetValue(cacheKey, out var current) && ReferenceEquals(current, entry))
            {
                _locks.Remove(cacheKey);
                toDispose = entry.Semaphore;
            }
        }

        toDispose?.Dispose();
    }

    private long ReadInvalidationGeneration()
    {
        lock (_invalidationGate)
        {
            return _invalidationGeneration;
        }
    }

    /// <summary>Stores the token only when no secret invalidation happened since the request started; the check and the store are one step.</summary>
    private void TryStoreAcquired(string cacheKey, CachedTokenEntry entry, long generation)
    {
        lock (_invalidationGate)
        {
            if (_invalidationGeneration != generation)
            {
                return;
            }

            _backoffs.TryRemove(cacheKey, out _);
            StoreCacheEntry(cacheKey, entry);
        }
    }

    private void StoreCacheEntry(string cacheKey, CachedTokenEntry entry)
    {
        if (_cache.Count >= MaxCacheEntries)
        {
            var now = _timeProvider.GetUtcNow();
            foreach (var kv in _cache)
            {
                if (now >= kv.Value.RefreshAfterUtc)
                {
                    _cache.TryRemove(kv.Key, out _);
                }
            }

            if (_cache.Count >= MaxCacheEntries)
            {
                foreach (var oldest in _cache.OrderBy(kv => kv.Value.RefreshAfterUtc).Take(Math.Max(1, MaxCacheEntries / 10)))
                {
                    _cache.TryRemove(oldest.Key, out _);
                }
            }
        }

        _cache[cacheKey] = entry;
    }

    private void RecordFailureBackoff(string cacheKey, long generation)
    {
        lock (_invalidationGate)
        {
            if (_invalidationGeneration == generation)
            {
                RecordFailureBackoffCore(cacheKey);
            }
        }
    }

    private void RecordFailureBackoffCore(string cacheKey)
    {
        var now = _timeProvider.GetUtcNow();
        if (_backoffs.Count >= MaxCacheEntries)
        {
            foreach (var kv in _backoffs)
            {
                if (now >= kv.Value.NextRetryAllowedUtc)
                {
                    _backoffs.TryRemove(kv.Key, out _);
                }
            }

            if (_backoffs.Count >= MaxCacheEntries)
            {
                foreach (var oldest in _backoffs.OrderBy(kv => kv.Value.NextRetryAllowedUtc).Take(Math.Max(1, MaxCacheEntries / 10)))
                {
                    _backoffs.TryRemove(oldest.Key, out _);
                }
            }
        }

        _backoffs.AddOrUpdate(
            cacheKey,
            _ => new RetryCooldownEntry(1, now.AddSeconds(1)),
            (_, prev) =>
            {
                var nextFailures = Math.Min(prev.ConsecutiveFailures + 1, 10);
                var delaySeconds = Math.Min(MaxBackoffSeconds, 1 << Math.Min(nextFailures - 1, 5));
                return new RetryCooldownEntry(nextFailures, now.AddSeconds(delaySeconds));
            });
    }

    /// <summary>
    /// #1936: drops the tokens (and failure backoffs) acquired with <paramref name="secretRef"/>: the client secret or password reference of
    /// the descriptor, or the client secret of a password grant (<c>&lt;ref&gt;-client-secret</c>). The next call acquires a new token.
    /// </summary>
    public void OnSecretChanged(string secretRef)
    {
        if (string.IsNullOrWhiteSpace(secretRef))
        {
            return;
        }

        var changed = secretRef.Trim();
        var passwordRef = changed.EndsWith(DatasourceSecretRefPolicy.PasswordGrantClientSecretSuffix, StringComparison.OrdinalIgnoreCase)
            ? changed[..^DatasourceSecretRefPolicy.PasswordGrantClientSecretSuffix.Length]
            : null;
        lock (_invalidationGate)
        {
            // Requests in flight started with the previous secret: their result is discarded (see TryStoreAcquired).
            _invalidationGeneration++;
            foreach (var key in _cache.Keys.Concat(_backoffs.Keys).ToArray())
            {
                var bound = SecretRefOf(key);
                if (string.Equals(bound, changed, StringComparison.OrdinalIgnoreCase) ||
                    (passwordRef is not null && string.Equals(bound, passwordRef, StringComparison.OrdinalIgnoreCase)))
                {
                    _cache.TryRemove(key, out _);
                    _backoffs.TryRemove(key, out _);
                }
            }
        }
    }

    /// <summary>#1936: drops every cached token and backoff.</summary>
    public void OnAllSecretsChanged()
    {
        lock (_invalidationGate)
        {
            _invalidationGeneration++;
            _cache.Clear();
            _backoffs.Clear();
        }
    }

    /// <summary>The secret reference field of a cache key (see <see cref="BuildCacheKey"/>).</summary>
    private static string SecretRefOf(string cacheKey)
    {
        var parts = cacheKey.Split('\0');
        return parts.Length > SecretRefKeyField ? parts[SecretRefKeyField] : string.Empty;
    }

    private const int SecretRefKeyField = 6;

    private static string BuildCacheKey(HttpEndpointDescriptor descriptor, HttpOAuth2Config oauth2, string? requiredDomain)
    {
        var normalizedDomain = string.IsNullOrWhiteSpace(requiredDomain) ? string.Empty : requiredDomain.Trim().ToLowerInvariant();
        return string.Join(
            '\0',
            normalizedDomain,
            descriptor.Id.ToString("N"),
            ((int)descriptor.AuthMode).ToString(CultureInfo.InvariantCulture),
            oauth2.TokenUrl.Trim(),
            oauth2.ClientId.Trim(),
            oauth2.Username?.Trim() ?? string.Empty,
            descriptor.ApiKeySecretName ?? string.Empty,
            oauth2.Scope?.Trim() ?? string.Empty,
            ((int)oauth2.ClientAuthMethod).ToString(CultureInfo.InvariantCulture));
    }

    private static bool IsRedirect(HttpStatusCode code) =>
        code is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect or (HttpStatusCode)308;

    private static string? TryExtractSafeErrorCode(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("error", out var errProp) &&
                errProp.ValueKind == JsonValueKind.String)
            {
                var code = errProp.GetString()?.Trim();
                if (!string.IsNullOrEmpty(code) && SafeOAuthErrorCodePattern().IsMatch(code))
                {
                    return code;
                }
            }
        }
        catch (JsonException)
        {
            // Non-JSON error body; never echo raw text.
        }

        return null;
    }

    private static async Task<string> ReadBoundedUtf8Async(HttpContent content, int maxBytes, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[4096];
        int total = 0;
        int read;
        while ((read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > maxBytes)
            {
                throw new HttpOAuth2TokenException("OAuth2 token response exceeded maximum allowed size.");
            }

            ms.Write(buffer, 0, read);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    public void Dispose()
    {
        List<KeyLock> locks;
        lock (_stateGate)
        {
            _disposed = true;
            locks = _locks.Values.ToList();
            _locks.Clear();
        }

        foreach (var entry in locks)
        {
            if (entry.RefCount == 0)
            {
                entry.Semaphore.Dispose();
            }
        }
    }
}
