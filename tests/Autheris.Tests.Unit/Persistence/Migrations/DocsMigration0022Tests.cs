using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Docs;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

[Trait("Category", "Security")]
public sealed class DocsMigration0022Tests
{
    [Fact]
    public void Migration0022_GlobalTableAllowlistMatchesDocumentScope()
    {
        GovernanceGlobalTables.IsGlobal("DOC_OFFICIAL_DOCUMENTS").ShouldBeTrue();
        GovernanceGlobalTables.IsGlobal("DOC_TENANT_DOCUMENTS").ShouldBeFalse();
        GovernanceGlobalTables.IsGlobal("DOC_TENANT_USAGE").ShouldBeFalse();
        DocumentStoreSql.CreateTenantPgSql.ShouldContain("tenant_id");
        DocumentStoreSql.CreateTenantSsSql.ShouldContain("tenant_id");
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln"))) dir = dir.Parent;
        dir.ShouldNotBeNull("Autheris.sln was not found above test output directory.");
        return dir.FullName;
    }
}
