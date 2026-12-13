namespace Autheris.Application.Identity.Providers;

using System;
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
    private readonly CircuitBreaker _breaker = new();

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

    public bool IsCircuitBreakerOpen => _breaker.IsOpen(_time.GetUtcNow());

    public int ConsecutiveFailures => _breaker.ConsecutiveFailures;

    public async Task<ProviderRoleResult> GetRolesAsync(
        ResolvedIdentity identity,
        IdentityRealm realm,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        cancellationToken.ThrowIfCancellationRequested();

        if (_breaker.IsOpen(_time.GetUtcNow()))
        {
            // Circuit is open - fail closed
            return ProviderRoleResult.FailedResult;
        }

        using var timeoutCts = new CancellationTokenSource(_timeout, _time);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        try
        {
            var groups = await _adapter.GetTransitiveMemberOfAsync(identity.UserKey, linkedCts.Token).ConfigureAwait(false);
            var appRoles = await _adapter.GetAppRoleAssignmentsAsync(identity.UserKey, linkedCts.Token).ConfigureAwait(false);

            _breaker.RecordSuccess();

            // More groups than the cap (a further page beyond it) is unknown, not a truncated list: a dropped group could carry a deny.
            if (groups.Count > _maxGroups)
            {
                return ProviderRoleResult.FailedResult;
            }

            var tokenIssuer = FirstClaimValue(identity.RawClaims, "iss");
            if (!EntraDirectoryClaim.TryReadEntraDirectoryId(identity.RawClaims, out var tokenTid)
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
            // 429 Throttle response - record failure and trip the circuit for Retry-After duration if large
            var backoff = throttled.RetryAfter > TimeSpan.Zero ? throttled.RetryAfter : _circuitBreakDuration;
            _breaker.RecordFailure(_time.GetUtcNow(), _failureThreshold, backoff);
            return ProviderRoleResult.FailedResult;
        }
        catch (Exception)
        {
            // Fail-closed on adapter error or provider timeout
            _breaker.RecordFailure(_time.GetUtcNow(), _failureThreshold, _circuitBreakDuration);
            return ProviderRoleResult.FailedResult;
        }
    }

    public void ResetCircuitBreaker() => _breaker.RecordSuccess();

    private static string? FirstClaimValue(IReadOnlyList<System.Security.Claims.Claim> claims, string type) =>
        claims.FirstOrDefault(c => string.Equals(c.Type, type, StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(c.Value))?.Value;

    private sealed class CircuitBreaker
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
