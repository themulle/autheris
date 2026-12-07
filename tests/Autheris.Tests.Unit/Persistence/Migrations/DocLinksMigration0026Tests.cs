using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Docs;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

[Trait("Category", "Security")]
public sealed class DocLinksMigration0026Tests
{
    [Fact]
    public void Migration0026_LinksAreTenantScopedNotGlobal_AndSqlIsAlwaysTenantFiltered()
    {
        GovernanceGlobalTables.IsGlobal("DOC_LINKS").ShouldBeFalse();
        DocLinkOperations.ListSourceSql.ShouldContain("tenant_id = @tenant_id");
        DocLinkOperations.DeleteSourceSql.ShouldContain("tenant_id = @tenant_id");
        DocLinkOperations.DeleteTenantSql.ShouldContain("tenant_id = @tenant_id");
        DocLinkOperations.InsertSql.ShouldContain("@tenant_id");
    }

    [Fact]
    public void Migration0026_DocumentDeleteAndPurgeRemoveLinksInTheSameTransaction()
    {
        DocLinkOperations.DeleteDeletedOfficialDocSql.ShouldContain("DOC_LINKS");
        DocLinkOperations.DeleteDeletedTenantDocSql.ShouldContain("tenant_id = @tenant_id");
        var deleteSource = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Autheris.Infrastructure", "Persistence", "Docs", "DocumentStoreOperations.cs"));
        deleteSource.ShouldContain("DocLinkOperations.DeleteForDeletedDocumentAsync");
        deleteSource.ShouldContain("DocLinkOperations.DeleteForTenantAsync");
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln"))) dir = dir.Parent;
        dir.ShouldNotBeNull("Autheris.sln was not found above test output directory.");
        return dir.FullName;
    }
}
