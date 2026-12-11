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
public sealed class PostgreSqlConsentQueryContractTests : ConsentQueryContractTestsBase
{
    private PostgreSqlTestDatabase? _db;
    private PostgreSqlGovernanceRepository? _repo;

    protected override async Task<IGovernanceRepository?> CreateRepositoryAsync()
    {
        _db = await PostgreSqlTestDatabase.CreateAsync();
        if (!_db.IsAvailable)
        {
            return null;
        }

        IHostEnvironment env = new TestHostEnvironment("Development");
        var options = Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions
            {
                Provider = "PostgreSql", ConnectionString = _db.ConnectionString, SeedDemoData = false
            }
        });
        _repo = GovernanceStoreFactory.CreatePostgreSql(Substitute.For<IEpochValidationService>(), options, env, individualGrantLimits: GrantLimits);
        return _repo;
    }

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

        // A plan on empty, unanalysed tables says nothing: every index (also the all-tenant partial expiry index
        // ix_consents_expiry) is estimated at one row. Seed a multi-tenant population of unrevoked consents and
        // analyse it, so the planner sees what a real store looks like.
        await using (var seed = new NpgsqlCommand(@"
            INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active)
            SELECT 'sc02-t' || g, 'X', 'src', 'sch', 'tbl' || g, 'tbl' || g, 1 FROM generate_series(1, 50) g;
            INSERT INTO CONSENTS (id, effect, grantee_type, valid_from, valid_to, is_revoked, tenant_id, table_id, grantee_sid_norm)
            SELECT 'sc02-c' || g, 'ALLOW', 'USER', now(), now() + interval '30 days', 0,
                   'sc02-tenant-' || (g % 20), 'sc02-t' || (g % 50 + 1), 'S-SC02-' || g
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
            "AND c.is_revoked = 0 AND c.tenant_id = @tenant" + PostgreSqlGovernanceRepository.SubjectPredicate, conn);
        cmd.Parameters.AddWithValue("@d", "src");
        cmd.Parameters.AddWithValue("@s", "sch");
        cmd.Parameters.AddWithValue("@t", "tbl7");
        cmd.Parameters.AddWithValue("@tenant", "sc02-tenant-3");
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

        // The CONSENTS access must be a tenant-scoped index lookup through one of the tenant-leading consent query
        // indexes: tenant_id is an index condition, never a filter over an all-tenant index such as ix_consents_expiry.
        var consentScan = lines.FindIndex(l => l.Contains(" on consents c", StringComparison.OrdinalIgnoreCase));
        consentScan.ShouldBeGreaterThanOrEqualTo(0, text);
        lines[consentScan].ShouldMatch(@"Index (Only )?Scan using (ix_consents_tenant_table|ix_consents_tenant_grantee) on consents c", text);
        var indexCond = lines.Skip(consentScan + 1).TakeWhile(l => !l.TrimStart().StartsWith("->", StringComparison.Ordinal))
            .FirstOrDefault(l => l.Contains("Index Cond:", StringComparison.Ordinal));
        indexCond.ShouldNotBeNull(text);
        indexCond.ShouldContain("tenant_id = ", Case.Sensitive, text);
    }

    [Theory]
    [InlineData("ix_consents_tenant_table")]
    [InlineData("ix_consents_tenant_grantee")]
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
