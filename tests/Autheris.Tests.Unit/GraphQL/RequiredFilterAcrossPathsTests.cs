using System.Collections.Immutable;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;
using RequiredFilterColumnMissingException = TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>One required-filter rule for the SQL tree and the HTTP root: columns and groups are both required when a table declares both.</summary>
public sealed class RequiredFilterAcrossPathsTests
{
    private static readonly TableIdentifier Logs = new("analytics", "main", "audit_logs");

    private static TableMetadata Meta(string[] columns, string[][] groups) => new()
    {
        Identifier = Logs,
        Table = new Table
        {
            SourceName = "analytics",
            SchemaName = "main",
            TableName = "audit_logs",
            SourceType = "PostgreSql",
            RequiredFilterColumns = [.. columns],
            RequiredFilterColumnGroups = [.. groups.Select(g => ImmutableArray.Create(g))]
        },
        PrimaryKeyColumns = ["id"],
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "integer" },
            new TableColumn { ColumnName = "tenant_id", DataType = "text" },
            new TableColumn { ColumnName = "action", DataType = "text" }
        ]
    };

    private static TableAccessDecision Decision() =>
        TableAccessDecision.Allowed(Logs, new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true);

    private static TreeQueryNode Root(TreeFilter? where) => new(Logs, ["id"]) { Where = where, Limit = 10 };

    [Fact]
    [Trait("Category", "Security")]
    public void Tree_GroupSatisfiedButRequiredColumnMissing_IsRefused()
    {
        var meta = Meta(["tenant_id"], [["action"]]);
        var access = new Dictionary<TableIdentifier, TreeTableAccess> { [Logs] = new(meta, Decision()) };

        Should.Throw<RequiredFilterColumnMissingException>(() => TreeSqlCompiler.Compile(
            Root(new TreeComparison("action", TreeFilterOperator.Eq, "x")), access, DatabaseDialect.PostgreSql));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void HttpRoot_WithoutTheRequiredFilter_IsRefused() =>
        Should.Throw<RequiredFilterColumnMissingException>(() =>
            GovernedTreeQueryService.ValidateHttpRootQuery(Root(null), Meta(["tenant_id"], []), Decision()));

    [Fact]
    [Trait("Category", "Security")]
    public void HttpRoot_WithTheRequiredFilter_IsAccepted() =>
        Should.NotThrow(() => GovernedTreeQueryService.ValidateHttpRootQuery(
            Root(new TreeComparison("tenant_id", TreeFilterOperator.Eq, "t")), Meta(["tenant_id"], []), Decision()));

    [Fact]
    [Trait("Category", "Security")]
    public void HttpRoot_RequiredColumnWithoutTheGroup_IsRefused() =>
        Should.Throw<RequiredFilterColumnMissingException>(() => GovernedTreeQueryService.ValidateHttpRootQuery(
            Root(new TreeComparison("tenant_id", TreeFilterOperator.Eq, "t")), Meta(["tenant_id"], [["action"]]), Decision()));
}
