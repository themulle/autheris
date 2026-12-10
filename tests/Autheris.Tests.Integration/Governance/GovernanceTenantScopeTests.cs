using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;
using NSubstitute;
using Autheris.Domain.Common;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance;

[Trait("Category", "Security")]
public sealed class GovernanceTenantScopeTests
{
    [Fact]
    public void Global_tables_allow_null_or_empty_tenant()
    {
        foreach (var table in GovernanceGlobalTables.All)
        {
            var result = TenantScope.RequireTenant((TenantId?)null, table);
            result.ShouldBe(default(TenantId));

            var resultStruct = TenantScope.RequireTenant(default(TenantId), table);
            resultStruct.ShouldBe(default(TenantId));

            var resultStr = TenantScope.RequireTenantString(null, table);
            resultStr.ShouldBe(string.Empty);
        }
    }

    [Theory]
    [InlineData("CONSENTS")]
    [InlineData("CONSENT_REQUESTS")]
    [InlineData("CONSENT_ROW_FILTERS")]
    [InlineData("CONSENT_COLUMN_RULES")]
    [InlineData("AUDIT_LOG")]
    public void Tenant_scoped_statement_without_tenant_throws(string table)
    {
        Should.Throw<ArgumentException>(() => TenantScope.RequireTenant((TenantId?)null, table))
            .Message.ShouldContain($"TenantId is required for tenant-scoped table '{table}'");

        Should.Throw<ArgumentException>(() => TenantScope.RequireTenant(default(TenantId), table))
            .Message.ShouldContain($"TenantId is required for tenant-scoped table '{table}'");

        Should.Throw<ArgumentException>(() => TenantScope.RequireTenantString(null, table))
            .Message.ShouldContain($"TenantId is required for tenant-scoped table '{table}'");

        Should.Throw<ArgumentException>(() => TenantScope.RequireTenantString("   ", table))
            .Message.ShouldContain($"TenantId is required for tenant-scoped table '{table}'");
    }

    [Theory]
    [InlineData("CONSENTS")]
    [InlineData("CONSENT_REQUESTS")]
    [InlineData("AUDIT_LOG")]
    public void Tenant_scoped_tables_return_valid_tenant(string table)
    {
        var tenant = new TenantId("tenant-alpha");
        var resolved = TenantScope.RequireTenant(tenant, table);
        resolved.ShouldBe(tenant);

        var resolvedNullable = TenantScope.RequireTenant((TenantId?)tenant, table);
        resolvedNullable.ShouldBe(tenant);

        var resolvedStr = TenantScope.RequireTenantString("tenant-alpha", table);
        resolvedStr.ShouldBe("tenant-alpha");
    }

    [Fact]
    public void IsGlobal_is_case_insensitive()
    {
        GovernanceGlobalTables.IsGlobal("tables").ShouldBeTrue();
        GovernanceGlobalTables.IsGlobal("TABLES").ShouldBeTrue();
        GovernanceGlobalTables.IsGlobal("consents").ShouldBeFalse();
        GovernanceGlobalTables.IsGlobal("CONSENTS").ShouldBeFalse();
    }

    [Fact]
    public void Global_table_allowlist_is_exact()
    {
        // SEC-SIMPL-22: pins the literal set; adding a table is a deliberate, reviewed change (issue #1794 classified every tenant-less table).
        GovernanceGlobalTables.All.OrderBy(t => t, StringComparer.Ordinal).ShouldBe(
        [
            "AUDIT_LOG_TRUNCATE_GUARD", "AUDIT_PURGE_CHECKPOINTS", "AUTHERIS_CDC_STREAMS", "AUTHERIS_CDC_STREAM_KEYS",
            "AUTHERIS_CDC_WATERMARKS", "CALLER_ATTRIBUTE_GENERATION", "CATALOG_STATE", "CLASSIFICATION_MASK_RULES",
            "COLUMN_CATALOG_SETTINGS", "COLUMN_CLASSIFICATIONS", "COLUMN_MASK_OVERRIDES", "DATASOURCE_SECRETS", "DATA_CLASSIFICATIONS",
            "DOC_OFFICIAL_DOCUMENTS", "MIGRATION_PURGE_REPORT", "POLICY_EPOCHS", "TABLES", "TABLE_CATALOG_SETTINGS", "TABLE_COLUMNS",
            "TABLE_INDEXES", "TABLE_INDEX_COLUMNS", "TABLE_PRIMARY_KEY_COLUMNS", "TABLE_RELATIONS", "TABLE_RELATION_KEYS", "TABLE_TAGS",
            "TRUSTED_DOCUMENT_APPS", "TRUSTED_DOCUMENT_APP_ORIGINS", "TRUSTED_DOCUMENT_APP_VERSIONS", "TRUSTED_DOCUMENT_GENERATION",
            "TRUSTED_DOCUMENT_HASHES", "UC_PROVISIONED_PRIVILEGES", "UC_PROVISIONING_FENCES", "VIRTUAL_FILTER_GENERATION",
        ]);
    }

    [Fact]
    public void Global_tables_have_no_tenant_id_column_in_baseline_schema()
    {
        // SEC-SIMPL-22: a table with a tenant_id column must never be allowlisted as global.
        var tenantTables = new[] { GovernanceBaseStep.ReadSql("postgresql"), GovernanceBaseStep.ReadSql("sqlserver") }
            .SelectMany(ddl => Regex.Matches(ddl, @"CREATE TABLE (?:IF NOT EXISTS )?(?:dbo\.)?""?(\w+)""?\s*\((.*?)\n\s*\);", RegexOptions.Singleline | RegexOptions.IgnoreCase))
            .Where(m => Regex.IsMatch(m.Groups[2].Value, @"\btenant_id\b", RegexOptions.IgnoreCase))
            .Select(m => m.Groups[1].Value.ToUpperInvariant())
            .ToList();

        tenantTables.ShouldNotBeEmpty("the DDL scan must find tenant-scoped tables (negative control)");
        GovernanceGlobalTables.All.Where(t => tenantTables.Contains(t, StringComparer.OrdinalIgnoreCase)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Consent_reads_with_null_tenant_throw()
    {
        // SEC-SIMPL-22: tenant-typed consent reads never drop the tenant predicate.
        var repo = new GovernanceRepository(Substitute.For<IGovernanceSqlDialect>());
        var table = new TableIdentifier("d", "s", "t");
        var subjects = new[] { new Sid("S-1") };

        await Should.ThrowAsync<ArgumentException>(async () => await repo.GetActiveConsentsForSubjectsAsync(subjects, table, DateTimeOffset.UtcNow, (TenantId?)null));
        await Should.ThrowAsync<ArgumentException>(async () => await repo.GetAllActiveConsentsForSubjectsAsync(subjects, null, null, (TenantId?)null));
    }
}
