namespace Autheris.Tests.Unit.Catalog.Discovery;

using System.Collections.Generic;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class DiscoveryScopeTests
{
    private static readonly HashSet<TableIdentifier> EmptyTables = [];

    [Fact]
    [Trait("Category", "Security")]
    public void CanSeeHiddenObject_AllowsOnlyAdminOrOwner_NeverWidenedByCatalogReadAdminScope()
    {
        var hiddenTable = DiscoveryTestBuilder.MakeTable("hr", "salaries", hidden: true);
        var ownedSet = new HashSet<TableIdentifier> { hiddenTable.Identifier };

        DiscoveryScope.CanSeeHiddenObject(hiddenTable, CallerScope.Subject, EmptyTables).ShouldBeFalse();
        DiscoveryScope.CanSeeHiddenObject(hiddenTable, CallerScope.Subject, ownedSet).ShouldBeTrue();
        DiscoveryScope.CanSeeHiddenObject(hiddenTable, CallerScope.CatalogOwner, EmptyTables).ShouldBeTrue();
        DiscoveryScope.CanSeeHiddenObject(hiddenTable, CallerScope.None, EmptyTables).ShouldBeFalse();
        DiscoveryScope.CanSeeHiddenObject(hiddenTable, CallerScope.Global, EmptyTables).ShouldBeTrue();
    }
}
