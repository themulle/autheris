namespace Autheris.Tests.Unit.Policy.Explain;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class QueryCostQuotaInspectorTests
{
    private static (QueryCostQuota Quota, IRateLimiterService Limiter, IClientTierResolver Resolver) Create(bool rateLimitingDisabled = false)
    {
        var resolver = Substitute.For<IClientTierResolver>();
        resolver.ResolveAsync(Arg.Any<System.Security.Claims.ClaimsPrincipal?>(), Arg.Any<string?>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(new ClientQuotaContext("sid-1", ClientTier.Standard, ClientQuotaPolicy.ForTier(ClientTier.Standard)));
        var limiter = Substitute.For<IRateLimiterService>();
        var options = Options.Create(new GatewayOptions { Insecure = new InsecureGettingStartedOptions { warn_disable_rate_limiting = rateLimitingDisabled } });
        return (new QueryCostQuota(resolver, limiter, options), limiter, resolver);
    }

    [Fact]
    public async Task IsMetered_RateLimitingEnabled_ReturnsTrue()
    {
        var (quota, _, _) = Create();

        (await quota.IsMeteredAsync(null, CancellationToken.None)).ShouldBeTrue();
    }

    [Fact]
    public async Task IsMetered_RateLimitingDisabled_ReturnsFalse()
    {
        var (quota, _, _) = Create(rateLimitingDisabled: true);

        (await quota.IsMeteredAsync(null, CancellationToken.None)).ShouldBeFalse();
    }

    [Fact]
    public async Task IsMetered_DoesNotReserveSettleOrCharge()
    {
        var (quota, limiter, _) = Create();

        await quota.IsMeteredAsync(null, CancellationToken.None);

        await limiter.DidNotReceiveWithAnyArgs().ReserveCostQuotaAsync(default!, default, default!, default);
        await limiter.DidNotReceiveWithAnyArgs().SettleCostQuotaAsync(default!, default, default, default!, default);
        await limiter.DidNotReceiveWithAnyArgs().CheckCostQuotaAsync(default!, default, default!, default);
    }

    [Fact]
    public async Task IsMetered_TierResolutionFails_Propagates()
    {
        var (quota, _, resolver) = Create();
        resolver.ResolveAsync(default, default, default, default).ReturnsForAnyArgs<ClientQuotaContext>(_ => throw new System.InvalidOperationException("boom"));

        await Should.ThrowAsync<System.InvalidOperationException>(() => quota.IsMeteredAsync(null, CancellationToken.None));
    }
}
