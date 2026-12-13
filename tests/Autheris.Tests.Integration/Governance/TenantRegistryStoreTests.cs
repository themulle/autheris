namespace Autheris.Tests.Integration.Governance;

using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Infrastructure.Persistence;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>CR-ADG-31 / WP-X0p: the persistent registry on SQLite (the same portable store backs PostgreSQL and SQL Server).</summary>
public sealed class TenantRegistryStoreTests : IDisposable
{
    private readonly PostgreSqlGovernanceRepository _repo = GovernanceTestDatabase.CreateRepository(Substitute.For<IEpochValidationService>());
    private ITenantRegistry Registry => _repo;

    public void Dispose() => _repo.Dispose();

    [Fact]
    public async Task FirstSeenTenant_Registered()
    {
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Registered);
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Existing);
    }

    [Fact]
    public async Task CaseVariantOfIdpOnlyTenant_Collision_AndEverySpellingOfTheGroupIsDenied()
    {
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Registered);

        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision); // the first spelling too
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Registered);
    }

    [Fact]
    public async Task Lookup_ReportsExistingAndCollision_AndNeverWrites()
    {
        (await Registry.TryGetAsync(default)).ShouldBeNull();                    // unknown: nothing is recorded
        (await Registry.TryGetAsync(default)).ShouldBeNull();
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Registered);   // so this is still the first sight

        (await Registry.TryGetAsync(default)).ShouldBe(TenantRegistration.Existing);
        // another spelling of a known group is not an existing tenant: only the registration path may mark the collision
        (await Registry.TryGetAsync(default)).ShouldBeNull();
        (await Registry.TryGetAsync(default)).ShouldBe(TenantRegistration.Existing);   // the lookup did not mark the group

        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);
        (await Registry.TryGetAsync(default)).ShouldBe(TenantRegistration.Collision);
        (await Registry.TryGetAsync(default)).ShouldBe(TenantRegistration.Collision);
    }

    [Fact]
    public async Task ConcurrentRegistration_OneWins()
    {
        var results = await Task.WhenAll(Enumerable.Range(0, 32)
            .Select(_ => Task.Run(async () => await Registry.RegisterOrGetAsync("iss", default))));

        results.Count(r => r == TenantRegistration.Registered).ShouldBe(1);
        results.Count(r => r == TenantRegistration.Existing).ShouldBe(31);
    }

    [Fact]
    public async Task ConcurrentCaseVariants_NeverBothAllowed()
    {
        var spellings = new[] { "Race", "RACE", "race" };
        var results = await Task.WhenAll(Enumerable.Range(0, 30)
            .Select(i => Task.Run(async () => (Spelling: spellings[i % 3], Result: await Registry.RegisterOrGetAsync("iss", default)))));

        results.Count(r => r.Result == TenantRegistration.Registered).ShouldBe(1);
        // After the dust settles every spelling is denied.
        foreach (var s in spellings)
        {
            (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);
        }
    }

    [Fact]
    public async Task ConfiguredTenants_Preseeded()
    {
        await Registry.PreseedAsync(["beta", "gamma"], default);

        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Existing);
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);
    }

    [Fact]
    public async Task ExistingCollisionGroup_InConfiguration_AllSpellingsDenied_AfterPreseed()
    {
        await Registry.PreseedAsync(["acme", "ACME", "beta", "", "not valid!"], default);

        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Existing);
    }

    [Fact]
    public async Task PreseedIsIdempotent()
    {
        await Registry.PreseedAsync(["beta"], default);
        await Registry.PreseedAsync(["beta"], default);

        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Existing);
    }

    [Fact]
    public async Task ExistingCollisionGroup_AllSpellingsDenied()
    {
        // X0p: a group that already carries two spellings (here recorded through the IdP path) denies every spelling, also a new one.
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Registered);
        (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);

        foreach (var spelling in new[] { "acme", "ACME", "Acme", "aCmE" })
        {
            (await Registry.RegisterOrGetAsync("iss", default)).ShouldBe(TenantRegistration.Collision);
            (await Registry.TryGetAsync(default)).ShouldBe(TenantRegistration.Collision);
        }
    }

    [Fact]
    public async Task ResolveCollision_KeepsTheChosenSpelling_AndReleasesTheGroup()
    {
        await Registry.RegisterOrGetAsync("iss", default);
        await Registry.RegisterOrGetAsync("iss", default);   // marks the group

        (await Registry.ResolveCollisionAsync(null, default)).Status.ShouldBe(TenantCollisionResolutionStatus.Resolved);

        (await Registry.TryGetAsync(default)).ShouldBe(TenantRegistration.Existing);   // the kept spelling is the group's tenant now
        (await Registry.TryGetAsync(default)).ShouldBeNull();                          // the other spelling is denied again (unknown to a lookup)
    }

    [Fact]
    public async Task ResolveCollision_GroupWithoutMark_ChangesNothing()
    {
        await Registry.RegisterOrGetAsync("iss", default);

        (await Registry.ResolveCollisionAsync(null, default)).Status.ShouldBe(TenantCollisionResolutionStatus.NotFound);   // unmarked: cannot be used to rename a tenant
        (await Registry.ResolveCollisionAsync(null, default)).Status.ShouldBe(TenantCollisionResolutionStatus.NotFound);
        (await Registry.TryGetAsync(default)).ShouldBe(TenantRegistration.Existing);
    }

    // ---- L-4 ------------------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task ResolveCollision_ReturnsThePreviousSpelling_BeforeItIsOverwritten()
    {
        await Registry.RegisterOrGetAsync("iss", default);
        await Registry.RegisterOrGetAsync("iss", default);

        var resolution = await Registry.ResolveCollisionAsync(null, default);

        resolution.Status.ShouldBe(TenantCollisionResolutionStatus.Resolved);
        resolution.PreviousTenantId.ShouldBe("acme");
    }

    [Fact]
    public async Task ResolveCollision_ExpectedCurrentMatches_Resolves()
    {
        await Registry.RegisterOrGetAsync("iss", default);
        await Registry.RegisterOrGetAsync("iss", default);

        var resolution = await Registry.ResolveCollisionAsync("acme", default);

        resolution.Status.ShouldBe(TenantCollisionResolutionStatus.Resolved);
        (await Registry.TryGetAsync(default)).ShouldBe(TenantRegistration.Existing);
    }

    [Fact]
    public async Task ResolveCollision_ExpectedCurrentDiffers_ChangesNothing()
    {
        await Registry.RegisterOrGetAsync("iss", default);
        await Registry.RegisterOrGetAsync("iss", default);

        var resolution = await Registry.ResolveCollisionAsync("Acme", default);

        resolution.Status.ShouldBe(TenantCollisionResolutionStatus.ExpectedMismatch);
        resolution.PreviousTenantId.ShouldBe("acme");
        (await Registry.TryGetAsync(default)).ShouldBe(TenantRegistration.Collision);   // still marked, still denied
    }
}
