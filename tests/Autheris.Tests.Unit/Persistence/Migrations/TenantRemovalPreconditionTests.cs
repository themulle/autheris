namespace Autheris.Tests.Unit.Persistence.Migrations;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence.Migrations;
using DuckDB.NET.Data;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class TenantRemovalPreconditionTests
{
    [Fact]
    public async Task CheckAsync_InternalConsentRequestsWithNullExternalKeys_DoNotCollide()
    {
        await using var connection = await OpenAsync(
            "CREATE TABLE consent_requests (tenant_id VARCHAR, request_id VARCHAR, external_system_id VARCHAR, external_reference VARCHAR)",
            "INSERT INTO consent_requests VALUES ('contoso', 'req-1', NULL, NULL), ('contoso', 'req-2', NULL, NULL), ('contoso', 'req-3', 'servicenow', NULL)");

        await TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true);
    }

    [Fact]
    public async Task CheckAsync_ExternalConsentRequestsWithDuplicateNonNullKeys_FailClosed()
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
    public async Task CheckAsync_IdentityUsersAndGroupsWithNullPartialIndexKeys_DoNotCollideOnPostgreSql()
    {
        await using var connection = await OpenAsync(
            "CREATE TABLE identity_users (tenant_id VARCHAR, realm_id VARCHAR, user_key VARCHAR, entra_object_id VARCHAR, immutable_id VARCHAR, object_sid VARCHAR, upn VARCHAR, external_id VARCHAR)",
            "CREATE TABLE identity_groups (tenant_id VARCHAR, realm_id VARCHAR, group_id VARCHAR, object_sid VARCHAR, external_id VARCHAR)",
            "INSERT INTO identity_users VALUES ('contoso', 'default', 'u1', NULL, NULL, NULL, NULL, NULL), ('contoso', 'default', 'u2', NULL, NULL, NULL, NULL, NULL)",
            "INSERT INTO identity_groups VALUES ('contoso', 'default', 'g1', NULL, NULL), ('contoso', 'default', 'g2', NULL, NULL)");

        await TenantRemovalPrecondition.CheckAsync(Context(connection), postgreSql: true);
    }

    [Fact]
    public async Task CheckAsync_IdentityUsersWithDuplicateNonNullPartialIndexKeys_FailClosed()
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
    public async Task CheckAsync_IdentityGroupsWithDuplicateNonNullPartialIndexKeys_FailClosed()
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
    public void BuildCollisionQuery_SqlServer_IncludesPartialFilterPredicatesOnly()
    {
        var consentKey = TenantRemovalPrecondition.RebuiltKeys.Single(
            k => k.Table == "consent_requests" && k.Columns == "external_system_id, external_reference");
        var groupSidKey = TenantRemovalPrecondition.RebuiltKeys.Single(
            k => k.Table == "identity_groups" && k.Columns == "realm_id, object_sid");
        var userExtKey = TenantRemovalPrecondition.RebuiltKeys.Single(
            k => k.Table == "identity_users" && k.Columns == "realm_id, external_id");
        var primaryKey = TenantRemovalPrecondition.RebuiltKeys.Single(
            k => k.Table == "virtual_filters" && k.Columns == "name");

        var consentSql = TenantRemovalPrecondition.BuildCollisionQuery(consentKey, postgreSql: false);
        var groupSidSql = TenantRemovalPrecondition.BuildCollisionQuery(groupSidKey, postgreSql: false);
        var userExtSql = TenantRemovalPrecondition.BuildCollisionQuery(userExtKey, postgreSql: false);
        var primaryKeySql = TenantRemovalPrecondition.BuildCollisionQuery(primaryKey, postgreSql: false);

        consentSql.ShouldBe(
            "SELECT COUNT(*) FROM (SELECT external_system_id, external_reference FROM dbo.consent_requests WHERE external_reference IS NOT NULL GROUP BY external_system_id, external_reference HAVING COUNT(*) > 1) d");
        groupSidSql.ShouldBe(
            "SELECT COUNT(*) FROM (SELECT realm_id, object_sid FROM dbo.identity_groups WHERE object_sid IS NOT NULL GROUP BY realm_id, object_sid HAVING COUNT(*) > 1) d");
        userExtSql.ShouldBe(
            "SELECT COUNT(*) FROM (SELECT realm_id, external_id FROM dbo.identity_users GROUP BY realm_id, external_id HAVING COUNT(*) > 1) d");
        primaryKeySql.ShouldBe(
            "SELECT COUNT(*) FROM (SELECT name FROM dbo.virtual_filters GROUP BY name HAVING COUNT(*) > 1) d");
    }

    [Fact]
    public void BuildCollisionQuery_PostgreSql_ExcludesNullsOnUniqueIndexesWithoutDuplicates()
    {
        var consentKey = TenantRemovalPrecondition.RebuiltKeys.Single(
            k => k.Table == "consent_requests" && k.Columns == "external_system_id, external_reference");
        var userExtKey = TenantRemovalPrecondition.RebuiltKeys.Single(
            k => k.Table == "identity_users" && k.Columns == "realm_id, external_id");
        var primaryKey = TenantRemovalPrecondition.RebuiltKeys.Single(
            k => k.Table == "virtual_filters" && k.Columns == "name");

        var consentSql = TenantRemovalPrecondition.BuildCollisionQuery(consentKey, postgreSql: true);
        var userExtSql = TenantRemovalPrecondition.BuildCollisionQuery(userExtKey, postgreSql: true);
        var primaryKeySql = TenantRemovalPrecondition.BuildCollisionQuery(primaryKey, postgreSql: true);

        consentSql.ShouldBe(
            "SELECT COUNT(*) FROM (SELECT external_system_id, external_reference FROM consent_requests WHERE external_reference IS NOT NULL AND external_system_id IS NOT NULL GROUP BY external_system_id, external_reference HAVING COUNT(*) > 1) d");
        userExtSql.ShouldBe(
            "SELECT COUNT(*) FROM (SELECT realm_id, external_id FROM identity_users WHERE realm_id IS NOT NULL AND external_id IS NOT NULL GROUP BY realm_id, external_id HAVING COUNT(*) > 1) d");
        primaryKeySql.ShouldBe(
            "SELECT COUNT(*) FROM (SELECT name FROM virtual_filters GROUP BY name HAVING COUNT(*) > 1) d");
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
}
