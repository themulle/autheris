using Autheris.Domain.Options;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Autheris.Infrastructure.Cache;

/// <summary>
/// The L1 memory cache that holds only consent decisions (<see cref="ConsentCacheService"/>). It is separate from the shared
/// <see cref="IMemoryCache"/>, so consent invalidation and consent entry churn never evict unrelated cached data. Its size budget is
/// <c>Caching:L1MemoryCache:SizeLimitMb</c>, independent of the shared cache's budget.
/// </summary>
public sealed class ConsentDecisionMemoryCache(IOptions<GatewayOptions>? options = null) : MemoryCache(new MemoryCacheOptions
{
    SizeLimit = (long)(options?.Value?.Caching?.L1MemoryCache?.SizeLimitMb ?? new L1MemoryCacheOptions().SizeLimitMb) * 1024 * 1024
});
