using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Tests.Common.Enforcement;
using Autheris.Tests.Integration.Governance;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>
/// The same request as the same caller over every channel and every kind of source: rows, masked values, visible columns and refusals are compared
/// with an independent oracle (<see cref="EnforcementOracle"/>). A difference passes only when <see cref="KnownDifferences"/> lists it, and a listed
/// difference that no longer occurs fails too. The nightly parity suite runs the same cases with SQL Server and more random ones.
/// </summary>
[Trait("Category", "Security")]
public sealed class EnforcementParityTests(EnforcementParityTests.Fixture fixture) : IClassFixture<EnforcementParityTests.Fixture>
{
    public static TheoryData<string> Names() => [.. EnforcementCases.Fixed.Select(c => c.Name)];

    [Theory]
    [MemberData(nameof(Names))]
    public void Fixed_case(string name) => fixture.Suite.Unlisted(name).ShouldBeEmpty();

    [Fact]
    public void Every_listed_difference_still_occurs() => fixture.Suite.NoLongerOccurring().ShouldBeEmpty("remove these entries from KnownDifferences");

    [Fact]
    public void Every_path_returns_the_expected_rows_in_some_case()
    {
        fixture.Suite.Compared.ShouldBeGreaterThan(2000);
        fixture.Suite.NeverAgreeing.ShouldBe(["analytics on prod", "olap on web"], "see product-analytics and olap-http in KnownDifferences");
    }

    [Fact]
    public async Task Random_cases() => (await fixture.Suite.UnlistedRandomAsync(seed: 20261225, count: 30)).ShouldBeEmpty();

    public sealed class Fixture : IAsyncLifetime
    {
        private EnforcementSuite? _suite;

        public EnforcementSuite Suite => _suite ?? throw new InvalidOperationException("The host did not start.");

        public async Task InitializeAsync() => _suite = await EnforcementSuite.StartAsync(new EnforcementDatabases(
            static () => GovernanceTestDatabase.CreateAsync("enforcement"), static () => PostgresDataSource.CreateAsync("enforcement")));

        public async Task DisposeAsync()
        {
            if (_suite is not null)
            {
                await _suite.DisposeAsync();
            }
        }
    }
}
