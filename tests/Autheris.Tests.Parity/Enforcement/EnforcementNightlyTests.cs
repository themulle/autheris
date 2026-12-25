using System.Globalization;
using System.Security.Cryptography;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Enforcement;
using Autheris.Tests.Parity.Infrastructure;
using Microsoft.Data.SqlClient;
using Shouldly;
using Testcontainers.MsSql;

namespace Autheris.Tests.Parity.Enforcement;

/// <summary>A host with the enforcement cases on PostgreSQL and SQL Server sources (the pull request suite has PostgreSQL only).</summary>
public sealed class EnforcementNightlyFixture : IAsyncLifetime
{
    private readonly MsSqlContainer _sqlServer = new MsSqlBuilder(TestImages.SqlServer).WithPassword("Aa1!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16))).Build();
    private EnforcementSuite? _suite;

    public EnforcementSuite Suite => _suite ?? throw new InvalidOperationException("The host did not start.");

    public async Task InitializeAsync()
    {
        ParityRunGuard.EnsureEnabled();
        await _sqlServer.StartAsync();
        _suite = await EnforcementSuite.StartAsync(new EnforcementDatabases(ParityGovernanceDatabase.CreateAsync, ParityGovernanceDatabase.CreateAsync, CreateSqlServerDatabaseAsync));
    }

    public async Task DisposeAsync()
    {
        if (_suite is not null)
        {
            await _suite.DisposeAsync();
        }

        await _sqlServer.DisposeAsync();
    }

    private async Task<string> CreateSqlServerDatabaseAsync()
    {
        await using var connection = new SqlConnection(_sqlServer.GetConnectionString());
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "CREATE DATABASE enforcement";
        await command.ExecuteNonQueryAsync();
        return new SqlConnectionStringBuilder(_sqlServer.GetConnectionString()) { InitialCatalog = "enforcement" }.ConnectionString;
    }
}

/// <summary>
/// The enforcement cases of the pull request on both database systems, and random cases of a daily seed. A failure prints the seed and the
/// complete case; the seed input of the workflow (<c>AUTHERIS_PARITY_SEED</c>) repeats it.
/// </summary>
[Trait("Category", "Parity")]
[Trait("Dialect", "Container")]
public sealed class EnforcementNightlyTests(EnforcementNightlyFixture fixture) : ParityTestBase, IClassFixture<EnforcementNightlyFixture>
{
    private const int RandomCases = 150;

    public static TheoryData<string> Names() => [.. EnforcementCases.Fixed.Select(c => c.Name)];

    [Theory]
    [MemberData(nameof(Names))]
    public void Fixed_case(string name) => fixture.Suite.Unlisted(name).ShouldBeEmpty();

    [Fact]
    public void Every_listed_difference_still_occurs() => fixture.Suite.NoLongerOccurring().ShouldBeEmpty("remove these entries from KnownDifferences");

    [Fact]
    public async Task Random_cases()
    {
        var seed = Environment.GetEnvironmentVariable(ParityEnvironment.SeedVar) is { Length: > 0 } text ? text : DateTime.UtcNow.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        (await fixture.Suite.UnlistedRandomAsync((int)(long.Parse(seed, CultureInfo.InvariantCulture) % int.MaxValue), RandomCases)).ShouldBeEmpty();
    }
}
