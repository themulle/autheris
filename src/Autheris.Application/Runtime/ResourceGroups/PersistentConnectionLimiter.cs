namespace Autheris.Application.Runtime.ResourceGroups;

using System;
using System.Collections.Generic;
using System.Threading;
using Autheris.Domain.Options;

/// <summary>
/// SEC H-07: Caps long-lived connections (WebSocket upgrades, Server-Sent Events) per principal and in total.
/// These connections never end on their own and therefore must not occupy the shared resource group slots.
/// </summary>
public sealed class PersistentConnectionLimiter
{
    private readonly object _sync = new();
    private readonly Dictionary<string, int> _perPrincipal = new(StringComparer.Ordinal);
    private int _total;

    public PersistentConnectionLimiter(ResourceGroupsOptions? options)
    {
        var opts = options ?? new ResourceGroupsOptions();
        MaxPerPrincipal = Math.Max(1, opts.MaxPersistentConnectionsPerPrincipal);
        MaxTotal = Math.Max(1, opts.MaxPersistentConnections);
    }

    public int MaxPerPrincipal { get; }
    public int MaxTotal { get; }

    /// <summary>
    /// Tries to reserve a connection slot. Returns null when the principal or the total limit is exhausted.
    /// The returned handle must be disposed when the connection ends.
    /// </summary>
    public IDisposable? TryAcquire(string principalKey)
    {
        ArgumentNullException.ThrowIfNull(principalKey);

        lock (_sync)
        {
            _perPrincipal.TryGetValue(principalKey, out var principalCount);

            if (principalCount >= MaxPerPrincipal || _total >= MaxTotal)
            {
                return null;
            }

            _perPrincipal[principalKey] = principalCount + 1;
            _total++;
        }

        return new Handle(this, principalKey);
    }

    public int GetPrincipalCount(string principalKey)
    {
        lock (_sync)
        {
            return _perPrincipal.TryGetValue(principalKey, out var c) ? c : 0;
        }
    }

    public int GetTotalCount()
    {
        lock (_sync)
        {
            return _total;
        }
    }

    private void Release(string principalKey)
    {
        lock (_sync)
        {
            Decrement(_perPrincipal, principalKey);
            if (_total > 0)
            {
                _total--;
            }
        }
    }

    private static void Decrement(Dictionary<string, int> map, string key)
    {
        if (map.TryGetValue(key, out var count))
        {
            if (count <= 1)
            {
                map.Remove(key);
            }
            else
            {
                map[key] = count - 1;
            }
        }
    }

    private sealed class Handle : IDisposable
    {
        private PersistentConnectionLimiter? _owner;
        private readonly string _principalKey;

        public Handle(PersistentConnectionLimiter owner, string principalKey)
        {
            _owner = owner;
            _principalKey = principalKey;
        }

        public void Dispose()
        {
            Interlocked.Exchange(ref _owner, null)?.Release(_principalKey);
        }
    }
}
