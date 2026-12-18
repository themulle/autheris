namespace Autheris.Tests.Unit.Persistence.Migrations;

using System.Linq;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class TenantRemovalPreconditionTests
{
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
}
