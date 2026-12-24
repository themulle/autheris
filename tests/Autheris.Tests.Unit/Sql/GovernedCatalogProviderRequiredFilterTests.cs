using System.Collections.Immutable;
using System.Reflection;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Catalog;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Catalog;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

namespace Autheris.Tests.Unit.Sql;

/// <summary>The governed SQL catalog carries the required filter columns and groups of the governance entry and notices a change of either.</summary>
public sealed class GovernedCatalogProviderRequiredFilterTests
{
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");

    public class RepoProxy : DispatchProxy
    {
        public TableMetadata? Metadata { get; set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            targetMethod?.Name == nameof(ITableMetadataRepository.GetTableMetadataAsync) ? Task.FromResult(Metadata) : throw new NotSupportedException(targetMethod?.Name);
    }

    private static TableMetadata Metadata(string[] columns, string[][] groups) => new()
    {
        Table = new Table
        {
            SourceType = "PostgreSql", SourceName = "sales", SchemaName = "dbo", TableName = "orders", DataSourceType = DataSourceType.Sql,
            RequiredFilterColumns = [.. columns],
            RequiredFilterColumnGroups = [.. groups.Select(g => ImmutableArray.Create(g))]
        },
        Identifier = Orders,
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "region", DataType = "text" }]
    };

    private static async Task<TableCatalogEntry> Entry(GovernedCatalogProvider sut)
    {
        var catalog = await sut.GetCatalogAsync(new GovernedDataSource("sales", "pg"), new[] { Orders }, CancellationToken.None);
        return catalog.Resolve(new SqlQualifiedName(new[] { new SqlIdentifier("dbo"), new SqlIdentifier("orders") }))!;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Entry_CarriesRequiredFilterColumnsAndGroups_AndRefreshesWhenTheyChange()
    {
        var gateway = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true } };
        gateway.WebSql.DataSourceMappings["sales"] = "pg";
        gateway.DataSources.Connections["pg"] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "x" };
        var repo = DispatchProxy.Create<IGovernanceRepository, RepoProxy>();
        var proxy = (RepoProxy)(object)repo;
        proxy.Metadata = Metadata(["tenant_id"], [["region"], ["id", "region"]]);
        var sut = new GovernedCatalogProvider(repo, Options.Create(gateway), new GovernedCatalogOptions { CacheTtlSeconds = 300 });

        var first = await Entry(sut);
        first.RequiredFilterColumns.ToArray().ShouldBe(new[] { "tenant_id" });
        first.RequiredFilterColumnGroups.Length.ShouldBe(2);
        first.RequiredFilterColumnGroups[1].ToArray().ShouldBe(new[] { "id", "region" });

        proxy.Metadata = Metadata(["tenant_id", "region"], [["region"]]);
        var second = await Entry(sut);
        second.RequiredFilterColumns.ToArray().ShouldBe(new[] { "tenant_id", "region" });
        second.RequiredFilterColumnGroups.Length.ShouldBe(1);
    }
}
