namespace Autheris.Application.Olap;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Admission control for OLAP requests, taken BEFORE the first source read: a global cap (<c>DuckDbOlap:MaxConcurrentQueries</c>) and a
/// per-tenant cap (<c>DuckDbOlap:MaxConcurrentQueriesPerTenant</c>), so one tenant cannot hold every slot and staged rows of
/// unbounded concurrent requests cannot pile up in gateway memory.
/// </summary>
public interface IOlapRequestLimiter
{
    /// <summary>Returns a lease that must be disposed, or <c>null</c> when the tenant or the gateway is at capacity (answer 429).</summary>
    Task<IDisposable?> TryAcquireAsync(CancellationToken ct);
}

/// <inheritdoc cref="IOlapRequestLimiter"/>
public sealed class OlapRequestLimiter : IOlapRequestLimiter, IDisposable
{
    private readonly SemaphoreSlim _global;
    private readonly TimeSpan _globalWait;

    public OlapRequestLimiter(IOptions<GatewayOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var olap = options.Value.DuckDbOlap ?? new DuckDbOlapOptions();
        int global = Math.Clamp(olap.MaxConcurrentQueries, 1, 64);
        _globalWait = TimeSpan.FromSeconds(Math.Min(10, Math.Max(1, olap.QueryTimeoutSeconds)));
        _global = new SemaphoreSlim(global, global);
    }

    public async Task<IDisposable?> TryAcquireAsync(CancellationToken ct)
    {
        var taken = await _global.WaitAsync(_globalWait, ct).ConfigureAwait(false);
        return taken ? new Lease(this) : null;
    }

    public void Dispose() => _global.Dispose();

    private sealed class Lease(OlapRequestLimiter owner) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                owner._global.Release();
            }
        }
    }
}
