namespace Autheris.Tests.Integration.Security.SingleDomain;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence.Migrations;
using DuckDB.NET.Data;
using Shouldly;
using Xunit;

/// <summary>
/// Governance step 0004 (single governance domain) fails closed before any statement when the governance data holds more than one tenant
/// or when a key rebuilt without the tenant column would collide; the reserved platform bucket, <c>*</c> and empty values are not tenants.
/// The precondition SQL runs unchanged on an in-memory DuckDB database in its PostgreSQL form (<c>information_schema</c>,
/// <c>current_schema()</c>, <c>LIKE ... ESCAPE</c>). The audit table tenant column may be dropped only with the step's own lint marker.
/// </summary>
[Trait("Category", "Security")]
public sealed class TenantRemovalMigrationSecurityTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task Step0004_Precondition_MultipleTenants_FailsClosed()
    {
        await using var connection = await OpenAsync(
            "CREATE TABLE caller_attributes (tenant_id VARCHAR, name VARCHAR)",
            "CREATE TABLE virtual_filters (owner_tenant_id VARCHAR, name VARCHAR)",
            "INSERT INTO caller_attributes VALUES ('contoso', 'department')",
            "INSERT INTO virtual_filters VALUES ('fabrikam', 'region')");

        var error = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true));

        error.Message.ShouldStartWith(TenantRemovalPrecondition.ErrorCode);
        error.Message.ShouldContain("2 tenants");
        error.Message.ShouldContain("caller_attributes");
        error.Message.ShouldContain("virtual_filters");
        error.Message.ShouldContain("Nothing was executed");

        // The precondition only reads: the data is untouched.
        (await CountAsync(connection, "caller_attributes")).ShouldBe(1);
        (await CountAsync(connection, "virtual_filters")).ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Step0004_Precondition_KeyCollision_FailsClosed()
    {
        // One tenant only, but a platform-bucket row and a tenant row share a key that the step rebuilds without the tenant column.
        await using var connection = await OpenAsync(
            "CREATE TABLE virtual_filters (tenant_id VARCHAR, name VARCHAR)",
            "INSERT INTO virtual_filters VALUES ('contoso', 'pii'), ('_platform', 'pii'), ('contoso', 'region')");

        var error = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true));

        error.Message.ShouldStartWith(TenantRemovalPrecondition.ErrorCode);
        error.Message.ShouldContain("virtual_filters (name): 1");
        error.Message.ShouldContain("Nothing was executed");
        (await CountAsync(connection, "virtual_filters")).ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Step0004_Precondition_PartialUniqueIndexNullKeys_DoNotCollide()
    {
        await using var connection = await OpenAsync(
            "CREATE TABLE consent_requests (tenant_id VARCHAR, request_id VARCHAR, external_system_id VARCHAR, external_reference VARCHAR)",
            "CREATE TABLE identity_users (tenant_id VARCHAR, realm_id VARCHAR, user_key VARCHAR, entra_object_id VARCHAR, immutable_id VARCHAR, object_sid VARCHAR, upn VARCHAR, external_id VARCHAR)",
            "CREATE TABLE identity_groups (tenant_id VARCHAR, realm_id VARCHAR, group_id VARCHAR, object_sid VARCHAR, external_id VARCHAR)",
            "INSERT INTO consent_requests VALUES ('contoso', 'req-1', NULL, NULL), ('contoso', 'req-2', NULL, NULL)",
            "INSERT INTO identity_users VALUES ('contoso', 'default', 'u1', NULL, NULL, NULL, NULL, NULL), ('contoso', 'default', 'u2', NULL, NULL, NULL, NULL, NULL)",
            "INSERT INTO identity_groups VALUES ('contoso', 'default', 'g1', NULL, NULL), ('contoso', 'default', 'g2', NULL, NULL)");

        await TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Step0004_Precondition_InternalConsentRequestsWithNullExternalKeys_DoNotCollide()
    {
        await using var connection = await OpenAsync(
            "CREATE TABLE consent_requests (tenant_id VARCHAR, request_id VARCHAR, external_system_id VARCHAR, external_reference VARCHAR)",
            "INSERT INTO consent_requests VALUES ('contoso', 'req-1', NULL, NULL), ('contoso', 'req-2', NULL, NULL), ('contoso', 'req-3', 'servicenow', NULL)");

        await TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Step0004_Precondition_ExternalConsentRequestsWithDuplicateNonNullKeys_FailClosed()
    {
        await using var connection = await OpenAsync(
            "CREATE TABLE consent_requests (tenant_id VARCHAR, request_id VARCHAR, external_system_id VARCHAR, external_reference VARCHAR)",
            "INSERT INTO consent_requests VALUES ('contoso', 'req-1', 'servicenow', 'CHG001'), ('_platform', 'req-2', 'servicenow', 'CHG001')");

        var error = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true));

        error.Code.ShouldBe(TenantRemovalPrecondition.ErrorCode);
        error.Message.ShouldContain("consent_requests (external_system_id, external_reference): 1");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Step0004_Precondition_IdentityUsersWithDuplicateNonNullPartialIndexKeys_FailClosed()
    {
        await using var connection = await OpenAsync(
            "CREATE TABLE identity_users (tenant_id VARCHAR, realm_id VARCHAR, user_key VARCHAR, entra_object_id VARCHAR, immutable_id VARCHAR, object_sid VARCHAR, upn VARCHAR, external_id VARCHAR)",
            "INSERT INTO identity_users VALUES ('contoso', 'default', 'u1', 'oid-1', NULL, NULL, 'alice@contoso.com', NULL), ('_platform', 'default', 'u2', 'oid-1', NULL, NULL, 'alice@contoso.com', NULL)");

        var error = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true));

        error.Code.ShouldBe(TenantRemovalPrecondition.ErrorCode);
        error.Message.ShouldContain("identity_users (realm_id, entra_object_id): 1");
        error.Message.ShouldContain("identity_users (realm_id, upn): 1");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Step0004_Precondition_IdentityGroupsWithDuplicateNonNullPartialIndexKeys_FailClosed()
    {
        await using var connection = await OpenAsync(
            "CREATE TABLE identity_groups (tenant_id VARCHAR, realm_id VARCHAR, group_id VARCHAR, object_sid VARCHAR, external_id VARCHAR)",
            "INSERT INTO identity_groups VALUES ('contoso', 'default', 'g1', 'S-1-5-21-1-2-3-512', NULL), ('_platform', 'default', 'g2', 'S-1-5-21-1-2-3-512', NULL)");

        var error = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true));

        error.Code.ShouldBe(TenantRemovalPrecondition.ErrorCode);
        error.Message.ShouldContain("identity_groups (realm_id, object_sid): 1");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Step0004_Precondition_PlatformAndStarSentinels_Ignored()
    {
        await using var connection = await OpenAsync(
            "CREATE TABLE caller_attributes (tenant_id VARCHAR, name VARCHAR)",
            "CREATE TABLE procedure_definitions (tenant_key VARCHAR, name VARCHAR)",
            "CREATE TABLE tenant_registry (tenant_id VARCHAR)",
            "INSERT INTO caller_attributes VALUES ('contoso', 'a'), ('_platform', 'b'), ('*', 'c'), ('', 'd'), (NULL, 'e')",
            "INSERT INTO procedure_definitions VALUES ('_platform', 'p1'), ('*', 'p2'), ('contoso', 'p3')",
            // The registry lists identity-provider tenants seen at ingress; it is dropped by the step and never counts.
            "INSERT INTO tenant_registry VALUES ('contoso'), ('fabrikam'), ('northwind')");

        await TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Step0004_Precondition_UnderscoreIsAnEscapedPrefix_NotAWildcard()
    {
        // 'x_contoso' does not start with '_' and is a second real tenant; an unescaped LIKE '_%' would hide it.
        await using var connection = await OpenAsync(
            "CREATE TABLE caller_attributes (tenant_id VARCHAR, name VARCHAR)",
            "INSERT INTO caller_attributes VALUES ('contoso', 'a'), ('x_contoso', 'b')");

        var error = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true));

        error.Message.ShouldContain("2 tenants");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("ALTER TABLE AUDIT_LOG_ENTRIES DROP COLUMN tenant_id;")]
    [InlineData("ALTER TABLE audit_log_entries DROP COLUMN IF EXISTS tenant_id;")]
    [InlineData("ALTER TABLE [dbo].[AUDIT_LOG_ENTRIES] DROP COLUMN [tenant_id];")]
    [InlineData("ALTER TABLE \"audit_log_entries\" DROP COLUMN \"tenant_id\";")]
    public void StepSqlLint_I1851Exception_OnlyWithMarker(string sql)
    {
        StepSqlLint.Validate(sql, guardSql: null, phase3Marker: "I1851-STEP0004").ShouldBeEmpty();

        // Without a marker, or with any other marker, dropping the audit tenant column is refused.
        StepSqlLint.Validate(sql, guardSql: null, phase3Marker: null).ShouldNotBeEmpty();
        StepSqlLint.Validate(sql, guardSql: null, phase3Marker: "I388-PHASE3").ShouldNotBeEmpty();
        StepSqlLint.Validate(sql, guardSql: null, phase3Marker: "I1851-STEP0005").ShouldNotBeEmpty();
        StepSqlLint.Validate(sql, guardSql: null, phase3Marker: "i1851-step0004").ShouldNotBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("ALTER TABLE audit_log_entries DROP COLUMN entry_hash;")]
    [InlineData("ALTER TABLE audit_log_entries DROP COLUMN previous_hash;")]
    [InlineData("ALTER TABLE audit_log_entries DROP COLUMN tenant_id, DROP COLUMN entry_hash;")]
    [InlineData("ALTER TABLE audit_log_entries ALTER COLUMN tenant_id TYPE TEXT;")]
    [InlineData("DELETE FROM audit_log_entries WHERE tenant_id = '';")]
    [InlineData("UPDATE audit_log_entries SET tenant_id = NULL;")]
    [InlineData("TRUNCATE TABLE audit_log_entries;")]
    [InlineData("DROP TABLE audit_log_entries;")]
    public void StepSqlLint_I1851Marker_AllowsOnlyTheTenantColumnDrop(string sql)
    {
        StepSqlLint.Validate(sql, guardSql: null, phase3Marker: "I1851-STEP0004").ShouldNotBeEmpty();
    }

    private static MigrationContext Context(DuckDBConnection connection) =>
        new(connection, Transaction: null, Logger: null, CancellationToken.None);

    private static async Task<DuckDBConnection> OpenAsync(params string[] statements)
    {
        var connection = new DuckDBConnection("Data Source=:memory:");
        await connection.OpenAsync();
        foreach (var statement in statements)
        {
            await using var command = connection.CreateCommand();
            command.CommandText = statement;
            await command.ExecuteNonQueryAsync();
        }

        return connection;
    }

    private static async Task<long> CountAsync(DuckDBConnection connection, string table)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM " + table;
        return Convert.ToInt64(await command.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }
}
