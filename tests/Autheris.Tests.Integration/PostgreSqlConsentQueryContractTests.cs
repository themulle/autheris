namespace Autheris.Tests.Integration;

using Autheris.Tests.Common;
using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Npgsql;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>WP-SC-01 on PostgreSQL: result parity of the indexed consent query and index usage.</summary>
[Collection(SerialIntegrationCollection.Name)]
public sealed class PostgreSqlConsentQueryContractTests(PostgreSqlConsentQueryContractTemplate template) : ConsentQueryContractTestsBase, IClassFixture<PostgreSqlConsentQueryContractTemplate>
{
    private PostgreSqlTestDatabase? _db;
    private PostgreSqlGovernanceRepository? _repo;

    protected override async Task<IGovernanceRepository?> CreateRepositoryAsync()
    {
        // Every test still gets its own database: a copy of the class template (#1994). The repository under test runs the migration
        // check and the initialization on it as on any database.
        _db = await template.CreateDatabaseAsync();
        if (!_db.IsAvailable)
        {
            return null;
        }

        _repo = GovernanceStoreFactory.CreatePostgreSql(Substitute.For<IEpochValidationService>(), GovernanceOptions(_db.ConnectionString), DevelopmentEnvironment(), individualGrantLimits: GrantLimits);
        return _repo;
    }

    internal static IHostEnvironment DevelopmentEnvironment() => new TestHostEnvironment("Development");

    internal static IOptions<GatewayOptions> GovernanceOptions(string connectionString) => Options.Create(new GatewayOptions
    {
        GovernanceDb = new GovernanceDbOptions
        {
            Provider = "PostgreSql", ConnectionString = connectionString, SeedDemoData = false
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
        await using var conn = new NpgsqlConnection(_db!.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(@"
            SELECT 1;", conn);
        cmd.Parameters.AddWithValue("@rid", Guid.NewGuid().ToString());
        cmd.Parameters.AddWithValue("@m", Guid.NewGuid().ToString());
        cmd.Parameters.AddWithValue("@sid", sid);
        await cmd.ExecuteNonQueryAsync();
    }

    [Fact]
    public async Task SEC_SC_02_ConsentQuery_IsServedByTheBaselineIndexes()
    {
        if (!Available) return;
        await using var conn = new NpgsqlConnection(_db!.ConnectionString);
        await conn.OpenAsync();

        // A plan on empty, unanalysed tables says nothing: every index (also the partial expiry index ix_consents_expiry)
        // is estimated at one row. Seed a population of unrevoked consents over many tables and analyse it, so the planner
        // sees what a real store looks like.
        await using (var seed = new NpgsqlCommand(@"
            INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active)
            SELECT 'sc02-t' || g, 'X', 'src', 'sch', 'tbl' || g, 'tbl' || g, 1 FROM generate_series(1, 50) g;
            INSERT INTO CONSENTS (id, effect, grantee_type, valid_from, valid_to, is_revoked, table_id, grantee_sid_norm)
            SELECT 'sc02-c' || g, 'ALLOW', 'USER', now(), now() + interval '30 days', 0,
                   'sc02-t' || (g % 50 + 1), 'S-SC02-' || g
            FROM generate_series(1, 400) g;
            ANALYZE TABLES;
            ANALYZE CONSENTS;
            SET enable_seqscan = off;", conn))
        {
            await seed.ExecuteNonQueryAsync();
        }

        await using var cmd = new NpgsqlCommand(
            "EXPLAIN SELECT c.id FROM CONSENTS c JOIN TABLES t ON c.table_id = t.id " +
            "WHERE LOWER(t.source_name) = LOWER(@d) AND LOWER(t.schema_name) = LOWER(@s) AND LOWER(t.table_name) = LOWER(@t) " +
            "AND c.is_revoked = 0" + PostgreSqlGovernanceRepository.SubjectPredicate, conn);
        cmd.Parameters.AddWithValue("@d", "src");
        cmd.Parameters.AddWithValue("@s", "sch");
        cmd.Parameters.AddWithValue("@t", "tbl7");
        cmd.Parameters.AddWithValue("@subjects", new[] { "X" });
        var lines = new System.Collections.Generic.List<string>();
        await using (var reader = await cmd.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync())
            {
                lines.Add(reader.GetString(0));
            }
        }

        var text = string.Join(Environment.NewLine, lines);
        text.ShouldContain("ux_tables_natural_ci");
        text.ShouldNotContain("Seq Scan");

        // The CONSENTS access must be a table-scoped index lookup through the table-leading consent query index: table_id is
        // an index condition, never a filter over an unrelated index such as ix_consents_expiry.
        var consentScan = lines.FindIndex(l => l.Contains(" on consents c", StringComparison.OrdinalIgnoreCase));
        consentScan.ShouldBeGreaterThanOrEqualTo(0, text);
        // Either a plain index scan of ix_consents_table, or a bitmap heap scan whose only child is a bitmap index scan of it
        // (with one domain a table holds more consents, so the planner may batch the heap reads; the lookup stays table-scoped).
        var indexLine = consentScan;
        if (!System.Text.RegularExpressions.Regex.IsMatch(lines[consentScan], @"Index (Only )?Scan using ix_consents_table on consents c"))
        {
            lines[consentScan].ShouldContain("Bitmap Heap Scan on consents c", Case.Sensitive, text);
            indexLine = consentScan + 1 + lines.Skip(consentScan + 1).TakeWhile(l => !l.Contains("Bitmap Index Scan", StringComparison.Ordinal)).Count();
            indexLine.ShouldBeLessThan(lines.Count, text);
            lines[indexLine].ShouldContain("Bitmap Index Scan on ix_consents_table", Case.Sensitive, text);
        }

        var indexCond = lines.Skip(indexLine + 1).TakeWhile(l => !l.TrimStart().StartsWith("->", StringComparison.Ordinal))
            .FirstOrDefault(l => l.Contains("Index Cond:", StringComparison.Ordinal));
        indexCond.ShouldNotBeNull(text);
        indexCond.ShouldContain("table_id = ", Case.Sensitive, text);
    }

    [Theory]
    [InlineData("ix_consents_table")]
    [InlineData("ix_consents_grantee")]
    [InlineData("ix_consent_column_rules_consent")]
    [InlineData("ix_consent_row_filters_consent")]
    [InlineData("ux_tables_natural_ci")]
    public async Task SEC_SC_02_Baseline_CreatesIndex(string index)
    {
        if (!Available) return;
        await using var conn = new NpgsqlConnection(_db!.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT COUNT(*) FROM pg_indexes WHERE indexname = @n", conn);
        cmd.Parameters.AddWithValue("@n", index);

        Convert.ToInt64(await cmd.ExecuteScalarAsync()).ShouldBe(1);
    }
}

/// <summary>The schema of <see cref="PostgreSqlConsentQueryContractTests"/>: migrated and initialized once by the repository factory, copied per test (#1994).</summary>
public sealed class PostgreSqlConsentQueryContractTemplate : PostgreSqlTemplateFixture
{
    protected override async Task PrepareAsync(string connectionString)
    {
        await using var repository = GovernanceStoreFactory.CreatePostgreSql(
            Substitute.For<IEpochValidationService>(),
            PostgreSqlConsentQueryContractTests.GovernanceOptions(connectionString),
            PostgreSqlConsentQueryContractTests.DevelopmentEnvironment());
    }
}
