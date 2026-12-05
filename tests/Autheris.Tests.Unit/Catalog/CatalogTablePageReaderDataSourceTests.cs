using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using NSubstitute;
using Shouldly;

namespace Autheris.Tests.Unit.Catalog;

[Trait("Category", "Security")]
public sealed class CatalogTablePageReaderDataSourceTests
{
    private static TableMetadata Table(string source, string name, bool active = true) => new()
    {
        Identifier = new TableIdentifier(source, "dbo", name),
        Table = new Table { SourceName = source, SchemaName = "dbo", TableName = name, DataSourceType = DataSourceType.Sql, IsActive = active },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
    };

    private static ITableMetadataRepository Repo(Func<CatalogTableQuery, CatalogTablePage?> page)
    {
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.QueryTablesAsync(Arg.Any<CatalogTableQuery>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult(page(ci.Arg<CatalogTableQuery>())!));
        return repo;
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ReadDataSourceAsync_BlankSource_Throws_WithoutQuerying(string source)
    {
        var repo = Repo(_ => new CatalogTablePage([], null));

        await Should.ThrowAsync<ArgumentException>(() => CatalogTablePageReader.ReadDataSourceAsync(repo, source));

        await repo.DidNotReceiveWithAnyArgs().QueryTablesAsync(default!, default);
    }

    [Theory]
    [InlineData("a%")]
    [InlineData("a_b")]
    public async Task ReadDataSourceAsync_PassesSourceVerbatim_AsExactFilter_NoPrefix(string source)
    {
        var seen = new List<CatalogTableQuery>();
        var repo = Repo(q => { seen.Add(q); return new CatalogTablePage([], null); });

        await CatalogTablePageReader.ReadDataSourceAsync(repo, source);

        seen.ShouldHaveSingleItem().ShouldSatisfyAllConditions(
            q => q.DataSource.ShouldBe(source),
            q => q.NamePrefix.ShouldBeNull(),
            q => q.Schema.ShouldBeNull(),
            q => q.IncludeInactive.ShouldBeFalse());
    }

    [Fact]
    public async Task ReadDataSourceAsync_SkipsInactiveTables()
    {
        var repo = Repo(_ => new CatalogTablePage([Table("crm", "orders"), Table("crm", "old", active: false)], null));

        var result = await CatalogTablePageReader.ReadDataSourceAsync(repo, "crm");

        result.Select(t => t.Identifier.TableName).ShouldBe(["orders"]);
    }

    [Fact]
    public async Task ReadDataSourceAsync_FailsClosed_OnBoundOverflow_StalledCursorOrNullPage()
    {
        var cursor = CatalogTableCursor.Encode(new TableIdentifier("crm", "dbo", "orders"));
        var endless = Repo(_ => new CatalogTablePage([Table("crm", "orders")], cursor));

        await Should.ThrowAsync<InvalidOperationException>(() => CatalogTablePageReader.ReadDataSourceAsync(endless, "crm", maxPages: 1));
        await Should.ThrowAsync<InvalidOperationException>(() => CatalogTablePageReader.ReadDataSourceAsync(
            Repo(q => new CatalogTablePage([Table("crm", "orders")], q.After is null ? cursor : q.After)), "crm", maxPages: 5));
        await Should.ThrowAsync<InvalidOperationException>(() => CatalogTablePageReader.ReadDataSourceAsync(Repo(_ => null), "crm"));
    }
}
