namespace Autheris.Tests.Integration;

using Autheris.Tests.Common;
using System;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>WP-SC-01 on SQL Server: result parity of the indexed consent query, chunking and baseline indexes.</summary>
[Collection(SerialIntegrationCollection.Name)]
public sealed class SqlServerConsentQueryContractTests(SqlServerConsentQueryContractTemplate template) : ConsentQueryContractTestsBase, IClassFixture<SqlServerConsentQueryContractTemplate>
{
    private SqlServerTestDatabase? _db;
    private SqlServerGovernanceRepository? _repo;

    protected override async Task<IGovernanceRepository?> CreateRepositoryAsync()
    {
        // Every test still gets its own database: a copy of the class template (#1994). The repository under test runs the migration
        // check and the initialization on it as on any database.
        _db = await template.CreateDatabaseAsync();
        if (!_db.IsAvailable)
        {
            return null;
        }

        _repo = GovernanceStoreFactory.CreateSqlServer(Substitute.For<IEpochValidationService>(), GovernanceOptions(_db.ConnectionString), DevelopmentEnvironment(), individualGrantLimits: GrantLimits);
        return _repo;
    }

    internal static IHostEnvironment DevelopmentEnvironment() => new TestHostEnvironment("Development");

    internal static IOptions<GatewayOptions> GovernanceOptions(string connectionString) => Options.Create(new GatewayOptions
    {
        GovernanceDb = new GovernanceDbOptions
        {
            Provider = "SqlServer", ConnectionString = connectionString, SeedDemoData = false
        }
    });

    protected override async Task DisposeRepositoryAsync()
    {
        if (_repo != null)
        {
            await _repo.DisposeAsync();
        }

        if (_db != null)
        {
            await _db.DisposeAsync();
        }
    }

    protected override async Task GrantGovernanceAdminAsync(string sid)
    {
        await using var conn = new SqlConnection(_db!.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = new SqlCommand(@"
            SELECT 1;", conn);
        cmd.Parameters.AddWithValue("@rid", Guid.NewGuid().ToString());
        cmd.Parameters.AddWithValue("@m", Guid.NewGuid().ToString());
        cmd.Parameters.AddWithValue("@sid", sid);
        await cmd.ExecuteNonQueryAsync();
    }

    [Theory]
    [InlineData("ix_consents_table", "CONSENTS")]
    [InlineData("ix_consents_grantee", "CONSENTS")]
    [InlineData("ix_consent_column_rules_consent", "CONSENT_COLUMN_RULES")]
    [InlineData("ix_consent_row_filters_consent", "CONSENT_ROW_FILTERS")]
    [InlineData("ux_tables_natural_ci", "TABLES")]
    public async Task SEC_SC_02_Baseline_CreatesIndex(string index, string table)
    {
        if (!Available) return;
        await using var conn = new SqlConnection(_db!.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = new SqlCommand("SELECT COUNT(*) FROM sys.indexes WHERE name = @n AND object_id = OBJECT_ID(@t)", conn);
        cmd.Parameters.AddWithValue("@n", index);
        cmd.Parameters.AddWithValue("@t", "dbo." + table);

        Convert.ToInt64(await cmd.ExecuteScalarAsync()).ShouldBe(1);
    }
}

/// <summary>The schema of <see cref="SqlServerConsentQueryContractTests"/>: migrated and initialized once by the repository factory, copied per test (#1994).</summary>
public sealed class SqlServerConsentQueryContractTemplate : SqlServerTemplateFixture
{
    protected override async Task PrepareAsync(string connectionString)
    {
        await using var repository = GovernanceStoreFactory.CreateSqlServer(
            Substitute.For<IEpochValidationService>(),
            SqlServerConsentQueryContractTests.GovernanceOptions(connectionString),
            SqlServerConsentQueryContractTests.DevelopmentEnvironment());
    }
}
