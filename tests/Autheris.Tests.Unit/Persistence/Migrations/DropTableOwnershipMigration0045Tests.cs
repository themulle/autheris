namespace Autheris.Tests.Unit.Persistence.Migrations;

using System;
using System.Linq;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

/// <summary>
/// #1009 W3-12b (D13, SEC-1009-48): step 0045 drops the per-table ownership model. Owners are not converted, owner grants are revoked
/// and the epochs are bumped; nothing in the code base still names the dropped tables. The executed behaviour on both engines is covered
/// by the integration test <c>DropTableOwnershipMigrationStep0045Tests</c>.
/// </summary>
[Trait("Category", "Security")]
public sealed class DropTableOwnershipMigration0045Tests
{
    private static readonly string[] DroppedTables = ["DATA_OWNER_DELEGATIONS", "TABLE_OWNERS", "DATA_OWNERS"];

    [Fact]
    public void DroppedTables_AreNoLongerGovernanceTables_GlobalOrRequiredAtStartup()
    {
        var names = Enum.GetValues<GovernanceTable>().Select(t => t.ToSqlName()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var dropped in DroppedTables)
        {
            names.ShouldNotContain(dropped);
            GovernanceGlobalTables.IsGlobal(dropped).ShouldBeFalse();
            GovernanceSchemaValidator.RequiredWave2Tables.ShouldNotContain(dropped);
        }
    }
}
