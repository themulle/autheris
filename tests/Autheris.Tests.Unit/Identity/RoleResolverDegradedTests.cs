namespace Autheris.Tests.Unit.Identity;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Identity;
using Autheris.Application.Identity.Caching;
using Autheris.Application.Identity.Providers;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>GOV-08: a role provider outage is a degraded resolution that is never cached, not an empty group set.</summary>
[Trait("Category", "Security")]
public sealed class RoleResolverDegradedTests
{
    private static readonly IdentityRealm Realm = new(
        "customer-b2b",
        IdentityRealmKind.Customer,
        RealmGroupSource.Resolver,
        RealmProvisioningMode.Scim,
        issuers: ["https://customer.auth.com"],
        resolverChain: ["p1", "p2"]);

    private static readonly ResolvedIdentity Identity = new(
        "user-1", "u@c.com", "User", "u@c.com", "customer-b2b", new List<Claim>());

    private readonly IRoleResolverCache _cache = Substitute.For<IRoleResolverCache>();

    private static IRoleProvider Provider(string id, Func<ProviderRoleResult> result)
    {
        var provider = Substitute.For<IRoleProvider>();
        provider.ProviderId.Returns(id);
        provider.GetRolesAsync(Arg.Any<ResolvedIdentity>(), Arg.Any<IdentityRealm>(), Arg.Any<CancellationToken>())
            .Returns(_ => Task.FromResult(result()));
        return provider;
    }

    private static ProviderRoleResult Groups(params string[] groups) =>
        new(new HashSet<string>(groups), new HashSet<string>(), new Dictionary<string, string>());

    [Fact]
    public async Task ProviderThrows_ResolutionDegraded_NotCached()
    {
        var sut = new RoleResolver([Provider("p1", () => throw new InvalidOperationException("down")), Provider("p2", () => Groups("S-1-5-21-1-2-3-4002"))], _cache);

        var resolution = await sut.ResolveAsync(Identity, Realm);

        resolution.IsDegraded.ShouldBeTrue();
        await _cache.DidNotReceiveWithAnyArgs().SetAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task GraphThrottled_ReturnsFailedResult()
    {
        var adapter = Substitute.For<IGraphClientAdapter>();
        adapter.GetTransitiveMemberOfAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<Task<IReadOnlyList<string>>>(_ => throw new GraphThrottledException(TimeSpan.FromSeconds(5), "429"));
        var provider = new GraphRoleProvider(adapter);

        var result = await provider.GetRolesAsync(Identity, Realm);

        result.Failed.ShouldBeTrue();
        result.Groups.ShouldBeEmpty();
    }

    [Fact]
    public async Task GraphCircuitOpen_ReturnsFailedResult()
    {
        var adapter = Substitute.For<IGraphClientAdapter>();
        adapter.GetTransitiveMemberOfAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<Task<IReadOnlyList<string>>>(_ => throw new InvalidOperationException("boom"));
        var provider = new GraphRoleProvider(adapter, failureThreshold: 1, circuitBreakDuration: TimeSpan.FromMinutes(1));

        await provider.GetRolesAsync(Identity, Realm);
        var whileOpen = await provider.GetRolesAsync(Identity, Realm);

        provider.IsCircuitBreakerOpen.ShouldBeTrue();
        whileOpen.Failed.ShouldBeTrue();
    }

    [Fact]
    public async Task MixedProviders_OneFails_Degraded()
    {
        var sut = new RoleResolver([Provider("p1", () => ProviderRoleResult.FailedResult), Provider("p2", () => Groups("S-1-5-21-1-2-3-4002"))], _cache);

        var resolution = await sut.ResolveAsync(Identity, Realm);

        resolution.Status.ShouldBe(RoleResolutionStatus.Degraded);
        resolution.Groups.ShouldBeEmpty();
        resolution.AppRoles.ShouldBeEmpty();
        await _cache.DidNotReceiveWithAnyArgs().SetAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task NoGroups_Success_ResolvedAndCached()
    {
        var sut = new RoleResolver([Provider("p1", () => ProviderRoleResult.Empty), Provider("p2", () => ProviderRoleResult.Empty)], _cache);

        var resolution = await sut.ResolveAsync(Identity, Realm);

        resolution.IsDegraded.ShouldBeFalse();
        resolution.Groups.ShouldBeEmpty();
        await _cache.Received(1).SetAsync("customer-b2b", "role:user-1", resolution, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task GraphCallerCancellation_RethrowsWithoutIncrementingFailuresOrOpeningBreaker()
    {
        var entraRealm = new IdentityRealm(
            "entra-workforce",
            IdentityRealmKind.EntraWorkforce,
            RealmGroupSource.Token,
            RealmProvisioningMode.Scim,
            issuers: ["https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0"]);
        var entraIdentity = new ResolvedIdentity(
            "user-1",
            "u@c.com",
            "User",
            "u@c.com",
            "entra-workforce",
            [
                new Claim("iss", "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0"),
                new Claim("tid", "11111111-1111-1111-1111-111111111111")
            ]);

        Func<string, CancellationToken, Task<IReadOnlyList<string>>> onTransitive = async (_, ct) =>
        {
            var tcs = new TaskCompletionSource<IReadOnlyList<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var reg = ct.Register(() => tcs.TrySetCanceled(ct));
            return await tcs.Task.ConfigureAwait(false);
        };
        var adapter = new StubGraphClientAdapter((key, ct) => onTransitive(key, ct));

        var provider = new GraphRoleProvider(adapter, timeout: TimeSpan.FromSeconds(30), failureThreshold: 2, circuitBreakDuration: TimeSpan.FromMinutes(1));

        for (var i = 0; i < 5; i++)
        {
            using var callerCts = new CancellationTokenSource();
            var task = provider.GetRolesAsync(entraIdentity, entraRealm, callerCts.Token);
            await callerCts.CancelAsync();

            await Should.ThrowAsync<OperationCanceledException>(() => task);
        }

        provider.ConsecutiveFailures.ShouldBe(0);
        provider.IsCircuitBreakerOpen.ShouldBeFalse();

        // Next non-cancelled call still proceeds normally and is not blocked by an open breaker.
        onTransitive = (_, _) => Task.FromResult<IReadOnlyList<string>>(["S-1-5-21-1-2-3-4002"]);

        var ok = await provider.GetRolesAsync(entraIdentity, entraRealm, CancellationToken.None);
        ok.Failed.ShouldBeFalse();
        ok.Groups.ShouldContain("S-1-5-21-1-2-3-4002");
    }

    [Fact]
    public async Task GraphProviderTimeout_CountsAsFailure_AndTripsBreaker()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        var adapter = new StubGraphClientAdapter(async (_, ct) =>
        {
            var tcs = new TaskCompletionSource<IReadOnlyList<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var reg = ct.Register(() => tcs.TrySetCanceled(ct));
            return await tcs.Task.ConfigureAwait(false);
        });

        var provider = new GraphRoleProvider(adapter, timeout: TimeSpan.FromSeconds(3), failureThreshold: 1, circuitBreakDuration: TimeSpan.FromSeconds(30), timeProvider: time);

        var task = provider.GetRolesAsync(Identity, Realm, CancellationToken.None);
        time.Advance(TimeSpan.FromSeconds(4));

        var result = await task;
        result.Failed.ShouldBeTrue();
        provider.ConsecutiveFailures.ShouldBe(1);
    }

    private sealed class StubGraphClientAdapter(Func<string, CancellationToken, Task<IReadOnlyList<string>>> onTransitiveMemberOf) : IGraphClientAdapter
    {
        public Task<IReadOnlyList<string>> GetTransitiveMemberOfAsync(string userKey, CancellationToken ct = default) =>
            onTransitiveMemberOf(userKey, ct);

        public Task<IReadOnlyList<string>> GetAppRoleAssignmentsAsync(string userKey, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<string>>([]);
    }
}
