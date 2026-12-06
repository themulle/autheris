namespace Autheris.Tests.Unit.Persistence.Migrations;

using System;
using System.IO;
using System.Linq;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DropGovernanceMigration0023And0024Tests
{
    [Fact]
    public void DroppedTables_AreNoLongerGovernanceTables_OrRequiredAtStartup()
    {
        var names = Enum.GetValues<GovernanceTable>().Select(t => t.ToSqlName()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var dropped in new[] { "COLUMN_MASKING_RULES", "ROLES", "ROLE_MEMBERS", "ACCESS_POLICIES", "ACCESS_POLICY_GRANTEES", "ACCESS_POLICY_SELECTORS" })
        {
            names.ShouldNotContain(dropped);
            GovernanceGlobalTables.IsGlobal(dropped).ShouldBeFalse();
            GovernanceSchemaValidator.RequiredWave2Tables.ShouldNotContain(dropped);
        }
    }

}
