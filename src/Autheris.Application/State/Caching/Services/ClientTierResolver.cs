namespace Autheris.Application.State.Caching.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed class ClientTierResolver : IClientTierResolver
{
    private readonly ILogger<ClientTierResolver> _logger;
    private readonly Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? _gatewayOptions;
    private readonly IRestrictedScopePolicy _restrictedScopes;
    private readonly ConcurrentDictionary<string, (ClientTier Tier, DateTimeOffset Expiry)> _apiKeyCache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ClientTier> _registeredKeys = new(StringComparer.Ordinal);

    private const int MaxCacheSize = 10_000;

    public ClientTierResolver(
        ILogger<ClientTierResolver> logger,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? gatewayOptions = null)
        : this(logger, gatewayOptions, RestrictedScopePolicy.Default, isInternal: true)
    {
    }

    public ClientTierResolver(
        ILogger<ClientTierResolver> logger,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions> gatewayOptions,
        IRestrictedScopePolicy restrictedScopes)
        : this(logger, gatewayOptions, restrictedScopes ?? throw new ArgumentNullException(nameof(restrictedScopes)), isInternal: true)
    {
    }

    private ClientTierResolver(
        ILogger<ClientTierResolver> logger,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? gatewayOptions,
        IRestrictedScopePolicy restrictedScopes,
        bool isInternal)
    {
        _ = isInternal;
        _logger = logger;
        _gatewayOptions = gatewayOptions;
        _restrictedScopes = restrictedScopes;

        var configuredKeys = gatewayOptions?.Value?.RateLimiting?.ClientTiers?.ApiKeys;
        if (configuredKeys != null)
        {
            foreach (var (key, tierName) in configuredKeys)
            {
                if (!string.IsNullOrWhiteSpace(key) && Enum.TryParse<ClientTier>(tierName, true, out var t))
                {
                    _registeredKeys[key.Trim()] = t;
                }
            }
        }
    }

    public void RegisterApiKey(string apiKey, ClientTier tier)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(apiKey);
        _registeredKeys[apiKey.Trim()] = tier;
    }

    public Task<ClientQuotaContext> ResolveAsync(
        ClaimsPrincipal? principal,
        string? apiKey,
        string? clientIp,
        CancellationToken ct = default)
    {
        var tierOptions = _gatewayOptions?.Value?.RateLimiting?.ClientTiers;

        // 1. Check registered API Key
        if (!string.IsNullOrWhiteSpace(apiKey))
        {
            var cleanKey = apiKey.Trim();
            if (_registeredKeys.TryGetValue(cleanKey, out var registeredTier))
            {
                var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(cleanKey));
                var hexHash = Convert.ToHexString(hashBytes).ToLowerInvariant();
                var subjectId = "key_" + hexHash[..16];

                EnsureCacheCapacity();
                _apiKeyCache[subjectId] = (registeredTier, DateTimeOffset.UtcNow.AddMinutes(10));
                return Task.FromResult(new ClientQuotaContext(subjectId, registeredTier, ClientQuotaPolicy.ForTier(registeredTier, tierOptions)));
            }
        }

        // 2. Check JWT Claims, Scopes, or RoleTierMappings from Principal
        if (principal?.Identity?.IsAuthenticated == true)
        {
            var scopes = ResolveEffectiveScopes(principal, out var isAgentIdentityFallback);
            var canonicalScope = GetCanonicalScopeIdentifierCore(scopes, tierOptions, matchConfiguredOnly: true);
            var subjectId = BuildAuthenticatedSubjectId(principal, canonicalScope);

            // Determine user/role ceiling (anti-escalation maximum tier)
            var tierClaim = principal.FindFirst("tier")?.Value ??
                            principal.FindFirst("client_tier")?.Value ??
                            principal.FindFirst("urn:autheris:tier")?.Value;

            ClientTier? explicitClaimTier = null;
            if (!string.IsNullOrWhiteSpace(tierClaim))
            {
                if (Enum.TryParse<ClientTier>(tierClaim, true, out var parsedClaimTier))
                {
                    explicitClaimTier = parsedClaimTier;
                }
                else
                {
                    // Any unrecognized or unparseable tier string specified in configuration or claims MUST fail closed to the lowest safe default
                    explicitClaimTier = ClientTier.Standard;
                }
            }

            // Check Role-to-Tier mappings
            ClientTier? highestRoleTier = null;
            if (tierOptions?.RoleTierMappings != null && tierOptions.RoleTierMappings.Count > 0)
            {
                foreach (var (role, tierStr) in tierOptions.RoleTierMappings)
                {
                    if (principal.IsInRole(role) && Enum.TryParse<ClientTier>(tierStr, true, out var mappedTier))
                    {
                        if (highestRoleTier == null || mappedTier > highestRoleTier.Value)
                        {
                            highestRoleTier = mappedTier;
                        }
                    }
                }
            }

            bool hasUserCeiling = explicitClaimTier.HasValue || highestRoleTier.HasValue;
            ClientTier maxPermittedTier = (explicitClaimTier, highestRoleTier) switch
            {
                (ClientTier claimTier, ClientTier roleTier) => claimTier > roleTier ? claimTier : roleTier,
                (ClientTier claimTier, null) => claimTier,
                (null, ClientTier roleTier) => roleTier,
                _ => ClientTier.Standard
            };

            // Check Scope-to-Tier mappings and ScopeLimits (prioritize scope mapping ahead of default role fallback, clamped by anti-escalation ceiling)
            ClientTier? matchedScopeTier = null;
            List<ClientTierLimitOverride>? matchedScopeLimits = null;

            if (scopes != null && scopes.Count > 0)
            {
                foreach (var rawScope in scopes)
                {
                    if (string.IsNullOrWhiteSpace(rawScope)) continue;
                    var bareScope = Autheris.Domain.Security.ScopeNames.ToBareName(rawScope.Trim());
                    if (string.IsNullOrWhiteSpace(bareScope)) continue;

                    if (tierOptions?.ScopeTierMappings != null && TryGetByBareScope(tierOptions.ScopeTierMappings, bareScope, out var mappedTierStr))
                    {
                        if (Enum.TryParse<ClientTier>(mappedTierStr, true, out var mappedScopeTierVal))
                        {
                            if (matchedScopeTier == null
                                || (isAgentIdentityFallback ? mappedScopeTierVal < matchedScopeTier.Value : mappedScopeTierVal > matchedScopeTier.Value))
                            {
                                matchedScopeTier = mappedScopeTierVal;
                            }
                        }
                        else
                        {
                            // unparseable fails closed to lowest safe default
                            matchedScopeTier ??= ClientTier.Standard;
                        }
                    }

                    if (tierOptions?.ScopeLimits != null &&
                        TryGetByBareScope(tierOptions.ScopeLimits, bareScope, out var scopeLimitDef) &&
                        scopeLimitDef != null)
                    {
                        matchedScopeLimits ??= [];
                        matchedScopeLimits.Add(scopeLimitDef);
                    }
                }
            }

            ClientTier effectiveTier = matchedScopeTier.HasValue
                ? (hasUserCeiling && matchedScopeTier.Value > maxPermittedTier ? maxPermittedTier : matchedScopeTier.Value)
                : (explicitClaimTier ?? highestRoleTier ?? ClientTier.Standard);

            ClientQuotaPolicy effectivePolicy = matchedScopeLimits is { Count: > 0 }
                ? ClientQuotaPolicy.CombineStrictestScopeLimits(effectiveTier, matchedScopeLimits, tierOptions)
                : ClientQuotaPolicy.ForTier(effectiveTier, tierOptions);

            return Task.FromResult(new ClientQuotaContext(subjectId, effectiveTier, effectivePolicy, canonicalScope));
        }

        // 3. M-16: Unknown X-API-Key values are ignored. Previously any random key created a fresh bucket;
        //    now the caller falls back to the IP-based anonymous bucket.
        if (!string.IsNullOrWhiteSpace(apiKey))
        {
            _logger.LogDebug("Unregistered X-API-Key ignored for quota resolution; falling back to anonymous IP bucket.");
        }

        // 4. Fallback: Pure Anonymous / Free tier with IP
        var ip = !string.IsNullOrWhiteSpace(clientIp) ? clientIp : $"unassigned_{Guid.NewGuid():N}";
        var freeSubject = $"anon_{ip}";
        return Task.FromResult(new ClientQuotaContext(freeSubject, ClientTier.Free, ClientQuotaPolicy.ForTier(ClientTier.Free, tierOptions)));
    }

    /// <summary>
    /// Scope canonicalization, delimiter sanitization, DoS bounds and ordinal sorting.
    /// </summary>
    internal static string? GetCanonicalScopeIdentifier(ClaimsPrincipal? principal) =>
        GetCanonicalScopeIdentifierCore(principal, tierOptions: null, matchConfiguredOnly: false);

    internal static string? GetCanonicalScopeIdentifier(ClaimsPrincipal? principal, ClientTierOptions? tierOptions) =>
        GetCanonicalScopeIdentifierCore(principal, tierOptions, matchConfiguredOnly: true);

    private IReadOnlySet<string> ResolveEffectiveScopes(ClaimsPrincipal principal, out bool isAgentIdentityFallback)
    {
        var rawScopes = TokenAccessScope.GetScopeSet(principal.Claims);
        isAgentIdentityFallback = rawScopes.Contains(TokenAccessScope.AgentIdentityScope);
        if (!isAgentIdentityFallback)
        {
            return rawScopes;
        }

        // Issue #2000: an agent identity without restricted-scope markers and without opt-out holds every configured restricted scope.
        var expanded = new HashSet<string>(rawScopes, StringComparer.OrdinalIgnoreCase);
        expanded.Remove(TokenAccessScope.AgentIdentityScope);
        foreach (var restricted in TokenAccessScope.GetHeldRestrictedScopes(principal, _restrictedScopes.Scopes))
        {
            expanded.Add(restricted);
        }

        return expanded;
    }

    private static string? GetCanonicalScopeIdentifierCore(ClaimsPrincipal? principal, ClientTierOptions? tierOptions, bool matchConfiguredOnly)
    {
        if (principal == null) return null;
        return GetCanonicalScopeIdentifierCore(TokenAccessScope.GetScopeSet(principal.Claims), tierOptions, matchConfiguredOnly);
    }

    private static string? GetCanonicalScopeIdentifierCore(IReadOnlySet<string>? rawScopes, ClientTierOptions? tierOptions, bool matchConfiguredOnly)
    {
        if (rawScopes == null || rawScopes.Count == 0) return null;

        var selectedScopes = new HashSet<string>(StringComparer.Ordinal);
        bool hasValidTokenScopes = false;
        foreach (var raw in rawScopes)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var bare = Autheris.Domain.Security.ScopeNames.ToBareName(raw.Trim());
            if (string.IsNullOrWhiteSpace(bare)) continue;

            var clean = SanitizeBareScope(bare);
            if (string.IsNullOrEmpty(clean)) continue;
            hasValidTokenScopes = true;

            if (matchConfiguredOnly)
            {
                bool matchesConfigured =
                    (tierOptions?.ScopeTierMappings != null && TryGetByBareScope(tierOptions.ScopeTierMappings, bare, out _)) ||
                    (tierOptions?.ScopeLimits != null && TryGetByBareScope(tierOptions.ScopeLimits, bare, out _));
                if (!matchesConfigured) continue;
            }

            if (selectedScopes.Count < 32)
            {
                selectedScopes.Add(clean);
            }
        }

        if (!hasValidTokenScopes) return null;
        if (matchConfiguredOnly && selectedScopes.Count == 0) return "default";
        if (selectedScopes.Count == 0) return null;

        var canonical = string.Join("+", selectedScopes.OrderBy(s => s, StringComparer.Ordinal));
        return canonical.Length > 256 ? canonical[..256] : canonical;
    }

    private static string SanitizeBareScope(string bare)
    {
        var sb = new StringBuilder(bare.Length);
        foreach (var ch in bare)
        {
            if (ch != ':' && ch != '+' && ch != '{' && ch != '}' && ch != '\r' && ch != '\n')
            {
                sb.Append(char.ToLowerInvariant(ch));
            }
        }

        return sb.ToString().Trim();
    }

    /// <summary>
    /// M-16 &amp; quota subject of an authenticated caller = user SID + client_id + canonicalScope.
    /// </summary>
    internal static string BuildAuthenticatedSubjectId(ClaimsPrincipal principal)
    {
        var canonicalScope = GetCanonicalScopeIdentifier(principal);
        return BuildAuthenticatedSubjectId(principal, canonicalScope);
    }

    internal static string BuildAuthenticatedSubjectId(ClaimsPrincipal principal, string? canonicalScope)
    {
        var userSid = principal.GetUserSid()?.Value;
        if (string.IsNullOrWhiteSpace(userSid))
        {
            userSid = principal.Identity?.Name;
        }

        var clientId = principal.FindFirst("client_id")?.Value ??
                       principal.FindFirst("azp")?.Value ??
                       principal.FindFirst("appid")?.Value;

        if (string.IsNullOrWhiteSpace(userSid))
        {
            userSid = principal.FindFirst("email")?.Value ??
                      principal.FindFirst(ClaimTypes.Email)?.Value ??
                      principal.FindFirst("preferred_username")?.Value ??
                      principal.FindFirst("upn")?.Value ??
                      clientId;
        }

        if (string.IsNullOrWhiteSpace(userSid))
        {
            var claimsSignature = string.Join(';', principal.Claims
                .Select(c => $"{c.Type}={c.Value}")
                .OrderBy(x => x, StringComparer.Ordinal));

            if (!string.IsNullOrWhiteSpace(claimsSignature))
            {
                var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(claimsSignature))).ToLowerInvariant();
                userSid = $"claims_{hash[..16]}";
            }
            else
            {
                userSid = $"anon_principal_{Guid.NewGuid():N}";
            }
        }

        var subject = $"user:{userSid}";
        if (!string.IsNullOrWhiteSpace(clientId) && !string.Equals(clientId, userSid, StringComparison.OrdinalIgnoreCase))
        {
            subject += $":{clientId}";
        }

        if (!string.IsNullOrWhiteSpace(canonicalScope))
        {
            subject += $":{canonicalScope}";
        }

        return subject;
    }

    private void EnsureCacheCapacity()
    {
        if (_apiKeyCache.Count >= MaxCacheSize)
        {
            var now = DateTimeOffset.UtcNow;
            foreach (var kvp in _apiKeyCache)
            {
                if (kvp.Value.Expiry <= now)
                {
                    _apiKeyCache.TryRemove(kvp.Key, out _);
                }
            }

            // If still over capacity after removing expired entries, clear half
            if (_apiKeyCache.Count >= MaxCacheSize)
            {
                _apiKeyCache.Clear();
            }
        }
    }

    private static bool TryGetByBareScope<TValue>(
        IReadOnlyDictionary<string, TValue> map,
        string bareScope,
        out TValue value)
    {
        if (map.TryGetValue(bareScope, out value!))
        {
            return true;
        }

        foreach (var (configuredScope, configuredValue) in map)
        {
            if (string.Equals(Autheris.Domain.Security.ScopeNames.ToBareName(configuredScope.Trim()), bareScope, StringComparison.OrdinalIgnoreCase))
            {
                value = configuredValue;
                return true;
            }
        }

        value = default!;
        return false;
    }
}
