namespace Autheris.Api.Security;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;

/// <summary>
/// Bounds the denial audit of a refused tenant header: at most one entry per principal per interval and a global cap per minute.
/// Suppressed entries are only counted. The check runs before any audit I/O.
/// </summary>
public sealed class CrossTenantDenialAuditLimiter(int globalPerMinute = 600)
{
    private static readonly TimeSpan PerPrincipalInterval = TimeSpan.FromSeconds(60);
    private const int MaxTrackedPrincipals = 10_000;

    private readonly ConcurrentDictionary<string, long> _last = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private long _windowStart;
    private int _windowCount;
    private long _suppressed;
    private long _nextSweep;

    public long Suppressed => Interlocked.Read(ref _suppressed);

    private void Suppress(string reason)
    {
        Interlocked.Increment(ref _suppressed);
        AuthMetrics.CrossTenantDenialSuppressed.Add(1, new KeyValuePair<string, object?>("reason", reason));
    }

    public bool TryAcquire(string principalKey, DateTimeOffset now)
    {
        var ticks = now.UtcTicks;
        lock (_gate)
        {
            if (_last.TryGetValue(principalKey, out var previous) && ticks - previous < PerPrincipalInterval.Ticks)
            {
                Suppress("principal");
                return false;
            }

            if (ticks - _windowStart >= TimeSpan.FromMinutes(1).Ticks)
            {
                _windowStart = ticks;
                _windowCount = 0;
            }

            if (_windowCount >= globalPerMinute)
            {
                Suppress("global");
                return false;
            }

            if (_last.Count >= MaxTrackedPrincipals)
            {
                // The full sweep is O(n); under a flood of new principals it runs at most once per interval.
                if (ticks >= _nextSweep)
                {
                    _nextSweep = ticks + PerPrincipalInterval.Ticks;
                    foreach (var entry in _last)
                    {
                        if (ticks - entry.Value >= PerPrincipalInterval.Ticks)
                        {
                            _last.TryRemove(entry.Key, out _);
                        }
                    }
                }

                if (_last.Count >= MaxTrackedPrincipals)
                {
                    Suppress("table_full");
                    return false;
                }
            }

            _windowCount++;
            _last[principalKey] = ticks;
            return true;
        }
    }
}
