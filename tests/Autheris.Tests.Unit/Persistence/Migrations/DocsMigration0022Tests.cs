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
        // One governance domain: official documents, user documents and the usage row carry no tenant column.
        foreach (var sql in new[]
                 {
                     DocumentStoreSql.CreateOfficialPgSql, DocumentStoreSql.CreateOfficialSsSql,
                     DocumentStoreSql.CreateUserPgSql, DocumentStoreSql.CreateUserSsSql,
                     DocumentStoreSql.EnsureUsagePgSql, DocumentStoreSql.EnsureUsageSsSql,
                 })
        {
            sql.ShouldNotContain("tenant_id", Case.Insensitive);
        }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln"))) dir = dir.Parent;
        dir.ShouldNotBeNull("Autheris.sln was not found above test output directory.");
        return dir.FullName;
    }
}
