using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>A table that declares required filter columns and required filter groups needs both to be satisfied.</summary>
[Trait("Category", "SqlGate")]
[RowPolicyGuardOff]
public class RequiredFilterColumnsAndGroupsTests
{
    private static readonly TableIdentity Orders = new("dbo", "orders");

    private static CompiledSql Compile(string sql)
    {
        var rowFilters = new DictPolicyProvider();
        rowFilters.NoPolicy.Add(Orders);
        var catalog = new InMemoryTableCatalog(new[]
        {
            new TableCatalogEntry(Orders,
                ImmutableArray.Create(new CatalogColumn("id", "integer"), new CatalogColumn("tenant_id", "varchar"), new CatalogColumn("region", "varchar"), new CatalogColumn("order_id", "integer")),
                ImmutableArray.Create("tenant_id"), 1,
                ImmutableArray.Create(ImmutableArray.Create("region"), ImmutableArray.Create("order_id")))
        }, "dbo");
        return new FastSqlEngine().Compile(sql.AsMemory(), new CompileRequest
        {
            TargetDialect = TargetSqlDialect.PostgreSql,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            Policy = new GovernancePolicy { RowFilters = rowFilters, Masks = new DictMaskProvider(), Catalog = catalog }
        }, CancellationToken.None);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void GroupSatisfied_ButRequiredColumnMissing_IsRejected() =>
        Assert.Throws<RequiredFilterColumnMissingException>(() => Compile("SELECT id FROM orders WHERE region = 'EU'"));

    [Fact]
    [Trait("Category", "Security")]
    public void RequiredColumnSatisfied_ButNoGroup_IsRejected() =>
        Assert.Throws<RequiredFilterColumnMissingException>(() => Compile("SELECT id FROM orders WHERE tenant_id = 't'"));

    [Fact]
    [Trait("Category", "Security")]
    public void RequiredColumnAndOneGroup_AreAccepted() =>
        Assert.NotNull(Compile("SELECT id FROM orders WHERE tenant_id = 't' AND order_id = 4").Sql);
}
