using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Application.Audit;

public sealed class AuthFailureAggregator : IAuthFailureAggregator
{
    private sealed class FailureBucket
    {
        public int Count;
        public int BruteForceReported;
        public DateTimeOffset FirstSeen = DateTimeOffset.UtcNow;
        public string? SamplePrincipal;
        public string? TenantId;
    }

    private readonly IAuditLogRepository _auditRepository;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<AuthFailureAggregator> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly int _bruteForceThreshold;
    private readonly ConcurrentDictionary<string, FailureBucket> _buckets = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<ForbiddenBucketKey, ForbiddenBucket> _forbiddenBuckets = new(ForbiddenBucketKeyComparer.Instance);

    private const int MaxBuckets = 5000;

    private readonly record struct ForbiddenBucketKey(long MinuteBucket, string Actor, string Path);

    private sealed class ForbiddenBucketKeyComparer : IEqualityComparer<ForbiddenBucketKey>
    {
        public static readonly ForbiddenBucketKeyComparer Instance = new();

        public bool Equals(ForbiddenBucketKey x, ForbiddenBucketKey y) =>
            x.MinuteBucket == y.MinuteBucket &&
            string.Equals(x.Actor, y.Actor, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.Path, y.Path, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode(ForbiddenBucketKey obj) =>
            HashCode.Combine(
                obj.MinuteBucket,
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Actor),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Path));
    }

    private sealed class ForbiddenBucket
    {
        public int Count;
        public DateTimeOffset FirstSeen;
        public required AuditLogEntry FirstEntry;
        public required string Path;
    }

    public AuthFailureAggregator(
        IAuditLogRepository auditRepository,
        IOptions<GatewayOptions> options,
        ILogger<AuthFailureAggregator> logger,
        int bruteForceThreshold = 20,
        TimeProvider? timeProvider = null)
    {
        _auditRepository = auditRepository ?? throw new ArgumentNullException(nameof(auditRepository));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _bruteForceThreshold = bruteForceThreshold;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task RecordFailureAsync(
        string sourceIp,
        string reasonCode,
        string? principal = null,
        string? tenantId = null,
        CancellationToken ct = default)
    {
        var key = BuildKey(sourceIp, reasonCode);
        var bucket = RegisterFailure(key, principal, tenantId, out var isFirst);
        if (!isFirst && bucket.SamplePrincipal == null && principal != null)
        {
            bucket.SamplePrincipal = principal;
        }

        if (isFirst)
        {
            var details = new AuditDetailsBuilder()
                .WithField("sourceIp", sourceIp)
                .WithField("reasonCode", reasonCode)
                .WithField("principal", principal ?? "anonymous")
                .WithField("count", 1)
                .Build();

            await SafeRecordAuditAsync(new AuditLogEntry
            {
                TenantId = AuditTenant(tenantId),
                EventType = AuditEventTypes.AuthFailed,
                ActorSid = new Sid(principal != null ? "S-1-5-21-UNCHECKED" : "S-1-0-0"),
                Decision = "DENY",
                TargetTable = "auth/session",
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = details
            }, ct).ConfigureAwait(false);
        }
        else if (Volatile.Read(ref bucket.Count) >= _bruteForceThreshold
            && Interlocked.CompareExchange(ref bucket.BruteForceReported, 1, 0) == 0)
        {
            var bfDetails = new AuditDetailsBuilder()
                .WithField("sourceIp", sourceIp)
                .WithField("reasonCode", reasonCode)
                .WithField("failureCount", Volatile.Read(ref bucket.Count))
                .WithField("threshold", _bruteForceThreshold)
                .Build();

            await SafeRecordAuditAsync(new AuditLogEntry
            {
                TenantId = AuditTenant(tenantId),
                EventType = AuditEventTypes.AuthBruteForceDetected,
                ActorSid = new Sid("S-1-0-0"),
                Decision = "DENY",
                TargetTable = "auth/bruteforce",
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = bfDetails
            }, ct).ConfigureAwait(false);
        }
    }

    public async Task RecordRateLimitAsync(
        string sourceIp,
        string? sid = null,
        string? tenantId = null,
        CancellationToken ct = default)
    {
        var key = BuildKey(sourceIp, "RATE_LIMIT");
        RegisterFailure(key, sid, tenantId, out var isFirst);

        if (isFirst)
        {
            var details = new AuditDetailsBuilder()
                .WithField("sourceIp", sourceIp)
                .WithField("reasonCode", "RATE_LIMIT_EXCEEDED")
                .WithField("sid", sid ?? "anonymous")
                .WithField("count", 1)
                .Build();

            await SafeRecordAuditAsync(new AuditLogEntry
            {
                TenantId = AuditTenant(tenantId),
                EventType = AuditEventTypes.RateLimitExceeded,
                ActorSid = new Sid(sid ?? "S-1-0-0"),
                Decision = "DENY",
                TargetTable = "gateway/ratelimit",
                TraceId = Guid.NewGuid().ToString("N"),
                DetailsJson = details
            }, ct).ConfigureAwait(false);
        }
    }

    public async Task RecordForbiddenAsync(
        AuditLogEntry entry,
        string path,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        var now = _timeProvider.GetUtcNow();
        var minuteBucket = now.ToUnixTimeSeconds() / 60;
        var actor = string.IsNullOrWhiteSpace(entry.ActorSid.Value) ? "S-1-0-0" : entry.ActorSid.Value;
        var normalizedPath = string.IsNullOrWhiteSpace(path) ? "/" : path;

        if (_forbiddenBuckets.Count >= MaxBuckets)
        {
            foreach (var existing in _forbiddenBuckets)
            {
                if (existing.Key.MinuteBucket < minuteBucket && Volatile.Read(ref existing.Value.Count) <= 1)
                {
                    _forbiddenBuckets.TryRemove(existing.Key, out _);
                }
            }

            if (_forbiddenBuckets.Count >= MaxBuckets)
            {
                normalizedPath = "*";
            }
        }

        var key = new ForbiddenBucketKey(minuteBucket, actor, normalizedPath);
        var isFirst = false;
        while (true)
        {
            var fresh = new ForbiddenBucket
            {
                Count = 1,
                FirstSeen = now,
                FirstEntry = entry,
                Path = normalizedPath
            };

            if (_forbiddenBuckets.TryAdd(key, fresh))
            {
                isFirst = true;
                break;
            }

            if (_forbiddenBuckets.TryGetValue(key, out var existingBucket))
            {
                Interlocked.Increment(ref existingBucket.Count);
                break;
            }
        }

        if (isFirst)
        {
            await SafeRecordAuditAsync(entry, ct).ConfigureAwait(false);
        }
    }

    private FailureBucket RegisterFailure(string key, string? principal, string? tenantId, out bool isFirst)
    {
        while (true)
        {
            var fresh = new FailureBucket
            {
                Count = 1,
                SamplePrincipal = principal,
                TenantId = tenantId
            };

            if (_buckets.TryAdd(key, fresh))
            {
                isFirst = true;
                return fresh;
            }

            // A flush may remove the bucket between TryAdd and TryGetValue; then the next iteration starts a new window.
            if (_buckets.TryGetValue(key, out var existing))
            {
                Interlocked.Increment(ref existing.Count);
                isFirst = false;
                return existing;
            }
        }
    }

    // DT-A-6: tenant-less (or unusable) failures are platform records; an unparsable tenant claim never becomes a tenant.
    private static TenantId AuditTenant(string? tenantId) => TenantId.TryParse(tenantId, out var tenant) ? tenant : TenantId.Platform;

    public async Task FlushAsync(CancellationToken ct = default)
    {
        foreach (var key in _buckets.Keys)
        {
            if (!_buckets.TryRemove(key, out var bucket))
            {
                continue;
            }

            var count = Volatile.Read(ref bucket.Count);
            if (count > 1)
            {
                var parts = key.Split('|');
                var ip = parts.Length > 0 ? parts[0] : "unknown";
                var reason = parts.Length > 1 ? parts[1] : "AUTH_FAILED";

                var details = new AuditDetailsBuilder()
                    .WithField("sourceIp", ip)
                    .WithField("reasonCode", reason)
                    .WithField("totalFailuresInWindow", count)
                    .WithField("firstSeen", bucket.FirstSeen.ToString("O"))
                    .Build();

                await SafeRecordAuditAsync(new AuditLogEntry
                {
                    TenantId = AuditTenant(bucket.TenantId),
                    EventType = AuditEventTypes.AuthFailed,
                    ActorSid = new Sid("S-1-0-0"),
                    Decision = "DENY",
                    TargetTable = "auth/aggregate",
                    TraceId = Guid.NewGuid().ToString("N"),
                    DetailsJson = details
                }, ct).ConfigureAwait(false);
            }
        }

        foreach (var key in _forbiddenBuckets.Keys)
        {
            if (!_forbiddenBuckets.TryRemove(key, out var bucket))
            {
                continue;
            }

            var count = Volatile.Read(ref bucket.Count);
            if (count > 1)
            {
                var first = bucket.FirstEntry;
                var details = new AuditDetailsBuilder()
                    .WithField("actorSid", first.ActorSid.Value)
                    .WithField("path", bucket.Path)
                    .WithField("minuteBucket", key.MinuteBucket)
                    .WithField("totalDenialsInWindow", count)
                    .WithField("suppressedDenialsInWindow", count - 1)
                    .WithField("firstSeen", bucket.FirstSeen.ToString("O"))
                    .Build();

                await SafeRecordAuditAsync(new AuditLogEntry
                {
                    TenantId = first.TenantId,
                    EventType = string.IsNullOrWhiteSpace(first.EventType) ? AuditEventTypes.AuthzEndpointDenied : first.EventType,
                    ActorSid = first.ActorSid,
                    Decision = "DENY",
                    TargetTable = first.TargetTable,
                    TraceId = Guid.NewGuid().ToString("N"),
                    DetailsJson = details
                }, ct).ConfigureAwait(false);
            }
        }
    }

    private string BuildKey(string ip, string reasonCode)
    {
        if (_buckets.Count >= MaxBuckets)
        {
            ip = ToSubnetPrefix(ip);
        }
        return $"{ip}|{reasonCode}";
    }

    private static string ToSubnetPrefix(string ipString)
    {
        if (IPAddress.TryParse(ipString, out var ip))
        {
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                var bytes = ip.GetAddressBytes();
                return $"{bytes[0]}.{bytes[1]}.{bytes[2]}.0/24";
            }
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                var bytes = ip.GetAddressBytes();
                return $"{Convert.ToHexString(bytes, 0, 8)}::/64";
            }
        }
        return ipString;
    }

    private async Task SafeRecordAuditAsync(AuditLogEntry entry, CancellationToken ct)
    {
        try
        {
            await _auditRepository.RecordAuditEventAsync(entry, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to record audit event for auth failure / rate limit: {Message}", ex.Message);
        }
    }
}
