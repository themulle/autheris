namespace Autheris.Tests.Unit.Policy.Explain;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class QueryCostQuotaInspectorTests
{
    private static (QueryCostQuota Quota, RecordingRateLimiter Limiter) Create(bool rateLimitingDisabled = false)
    {
        var limiter = new RecordingRateLimiter();
        var options = Options.Create(new GatewayOptions { Insecure = new InsecureGettingStartedOptions { warn_disable_rate_limiting = rateLimitingDisabled } });
        return (new QueryCostQuota(new FixedTierResolver(), limiter, options), limiter);
    }

    [Fact]
    public async Task IsMetered_RateLimitingEnabled_ReturnsTrue() =>
        (await Create().Quota.IsMeteredAsync(null, CancellationToken.None)).ShouldBeTrue();

    [Fact]
    public async Task IsMetered_RateLimitingDisabled_ReturnsFalse() =>
        (await Create(rateLimitingDisabled: true).Quota.IsMeteredAsync(null, CancellationToken.None)).ShouldBeFalse();

    [Fact]
    public async Task IsMetered_DoesNotReserveSettleOrCharge()
    {
        var (quota, limiter) = Create();

        await quota.IsMeteredAsync(null, CancellationToken.None);

        limiter.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task IsMetered_TierResolutionFails_Propagates()
    {
        var quota = new QueryCostQuota(new ThrowingTierResolver(), new RecordingRateLimiter(), Options.Create(new GatewayOptions()));

        await Should.ThrowAsync<InvalidOperationException>(() => quota.IsMeteredAsync(null, CancellationToken.None));
    }

    private sealed class ThrowingTierResolver : Autheris.Application.State.Caching.Interfaces.IClientTierResolver
    {
        public Task<Autheris.Application.State.Caching.Interfaces.ClientQuotaContext> ResolveAsync(
            System.Security.Claims.ClaimsPrincipal? principal, string? apiKey, string? clientIp, CancellationToken ct = default) =>
            throw new InvalidOperationException("boom");
    }
}
