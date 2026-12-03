namespace Autheris.Application.Identity.Providers;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;

public sealed class GraphRoleProvider : IRoleProvider
{
    public const string Id = "microsoft-graph";
    public string ProviderId => Id;

    private readonly IGraphClientAdapter _adapter;
    private readonly TimeSpan _timeout;
    private readonly int _failureThreshold;
    private readonly TimeSpan _circuitBreakDuration;
    private readonly int _maxGroups;
    private readonly TimeProvider _time;
    private readonly ConcurrentDictionary<string, TenantCircuitBreaker> _breakers = new(StringComparer.Ordinal);

    public GraphRoleProvider(
        IGraphClientAdapter adapter,
        TimeSpan? timeout = null,
        int failureThreshold = 5,
        TimeSpan? circuitBreakDuration = null,
        int maxGroups = 1024,
        TimeProvider? timeProvider = null)
    {
        _maxGroups = maxGroups;
        _adapter = adapter ?? throw new ArgumentNullException(nameof(adapter));
        _timeout = timeout ?? TimeSpan.FromSeconds(3);
        _failureThreshold = failureThreshold;
        _circuitBreakDuration = circuitBreakDuration ?? TimeSpan.FromSeconds(30);
        _time = timeProvider ?? TimeProvider.System;
    }

    public bool IsCircuitBreakerOpen
    {
        get
        {
            var now = _time.GetUtcNow();
            return _breakers.Values.Any(b => b.IsOpen(now));
        }
    }

    public int ConsecutiveFailures =>
        _breakers.Values.Select(b => b.ConsecutiveFailures).DefaultIfEmpty(0).Max();

    public bool IsCircuitBreakerOpenForTenant(TenantId tenantId) =>
        _breakers.TryGetValue(TenantKey(tenantId), out var breaker) && breaker.IsOpen(_time.GetUtcNow());

    public int GetConsecutiveFailures(TenantId tenantId) =>
        _breakers.TryGetValue(TenantKey(tenantId), out var breaker) ? breaker.ConsecutiveFailures : 0;

    public async Task<ProviderRoleResult> GetRolesAsync(
        ResolvedIdentity identity,
        IdentityRealm realm,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        cancellationToken.ThrowIfCancellationRequested();

        var breaker = _breakers.GetOrAdd(TenantKey(identity.TenantId), static _ => new TenantCircuitBreaker());
        if (breaker.IsOpen(_time.GetUtcNow()))
        {
            // Circuit is open for this tenant - fail closed
            return ProviderRoleResult.FailedResult;
        }

        using var timeoutCts = new CancellationTokenSource(_timeout, _time);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        try
        {
            var groups = await _adapter.GetTransitiveMemberOfAsync(identity.UserKey, linkedCts.Token).ConfigureAwait(false);
            var appRoles = await _adapter.GetAppRoleAssignmentsAsync(identity.UserKey, linkedCts.Token).ConfigureAwait(false);

            breaker.RecordSuccess();

            // More groups than the cap (a further page beyond it) is unknown, not a truncated list: a dropped group could carry a deny.
            if (groups.Count > _maxGroups)
            {
                return ProviderRoleResult.FailedResult;
            }

            var tokenIssuer = FirstClaimValue(identity.RawClaims, "iss");
            if (!Autheris.Domain.Tenancy.TenantClaimReader.TryReadEntraDirectoryId(identity.RawClaims, out var tokenTid)
                || !SidFormat.HasTenantBoundEntraIssuers(realm, tokenIssuer, tokenTid))
                return ProviderRoleResult.FailedResult;

            // Accepted: canonical SIDs and object-id GUIDs converted to cloud SIDs for tenant-bound Entra realms.
            var sids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var incomplete = false;
            foreach (var group in groups)
            {
                if (SidFormat.IsCanonical(group)
                    && (!SidFormat.IsWindowsAdDomainSid(group) || SidFormat.UsesWorkforceAdSids(realm.Kind)))
                    sids.Add(group);
                else if (Guid.TryParseExact(group, "D", out var objectId)
                    && SidFormat.TryFromEntraObjectId(objectId, realm, tokenIssuer, out var cloudSid, tokenTid))
                    sids.Add(cloudSid.Value);
                else
                    incomplete = true;
            }

            var result = new ProviderRoleResult(
                sids,
                new HashSet<string>(appRoles, StringComparer.OrdinalIgnoreCase),
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
            return incomplete ? result with { Failed = true } : result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Caller aborted the request: propagate cancellation without counting as a Graph failure or tripping the breaker.
            throw;
        }
        catch (GraphThrottledException throttled)
        {
            // 429 Throttle response - record failure and trip this tenant's circuit for Retry-After duration if large
            var backoff = throttled.RetryAfter > TimeSpan.Zero ? throttled.RetryAfter : _circuitBreakDuration;
            breaker.RecordFailure(_time.GetUtcNow(), _failureThreshold, backoff);
            return ProviderRoleResult.FailedResult;
        }
        catch (Exception)
        {
            // Fail-closed on adapter error or provider timeout for this tenant
            breaker.RecordFailure(_time.GetUtcNow(), _failureThreshold, _circuitBreakDuration);
            return ProviderRoleResult.FailedResult;
        }
    }

    public void ResetCircuitBreaker() => _breakers.Clear();

    private static string TenantKey(TenantId tenantId) =>
        string.IsNullOrWhiteSpace(tenantId.Value) ? "__default__" : tenantId.Value;

    private static string? FirstClaimValue(IReadOnlyList<System.Security.Claims.Claim> claims, string type) =>
        claims.FirstOrDefault(c => string.Equals(c.Type, type, StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(c.Value))?.Value;

    private sealed class TenantCircuitBreaker
    {
        private readonly object _lock = new();
        private int _consecutiveFailures;
        private DateTimeOffset _openUntil = DateTimeOffset.MinValue;

        public int ConsecutiveFailures
        {
            get
            {
                lock (_lock)
                {
                    return _consecutiveFailures;
                }
            }
        }

        public bool IsOpen(DateTimeOffset now)
        {
            lock (_lock)
            {
                return now < _openUntil;
            }
        }

        public void RecordSuccess()
        {
            lock (_lock)
            {
                _consecutiveFailures = 0;
                _openUntil = DateTimeOffset.MinValue;
            }
        }

        public void RecordFailure(DateTimeOffset now, int failureThreshold, TimeSpan breakDuration)
        {
            lock (_lock)
            {
                _consecutiveFailures++;
                if (_consecutiveFailures >= failureThreshold)
                {
                    _openUntil = now.Add(breakDuration);
                }
            }
        }
    }
}
