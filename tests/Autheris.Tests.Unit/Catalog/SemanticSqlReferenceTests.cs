namespace Autheris.Tests.Unit.Catalog;

using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1765: MCP <c>query_sql</c> with <c>FROM semantic.&lt;model&gt;</c>. The SQL target resolver qualifies the two-part name with the default data
/// source; the guardrail maps exactly that form to the session tenant's semantic model and nothing else.
/// </summary>
public sealed class SemanticSqlReferenceTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("pg")]
    [InlineData(null)]
    public void ShortSemanticReference_ResolvesInTheSessionTenantOnly(string? defaultDataSource)
    {
        var qualifier = defaultDataSource ?? "default";

        var resolved = CatalogObjectNames.ExpandSemanticSqlReference(new TableIdentifier(qualifier, "semantic", "sales"), defaultDataSource, TenantA);

        resolved.ShouldBe(SemanticVirtualTables.IdentifierFor(TenantA, "sales"));
        resolved.ShouldNotBe(SemanticVirtualTables.IdentifierFor(TenantB, "sales"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ForeignFullForm_StaysUnknown()
    {
        var foreign = SemanticVirtualTables.IdentifierFor(TenantB, "sales");

        CatalogObjectNames.ExpandSemanticSqlReference(foreign, "pg", TenantA).ShouldBe(foreign);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("other", "semantic", "sales")]
    [InlineData("pg", "public", "sales")]
    [InlineData("pg", "semantic", "metrics")]
    [InlineData("pg", "SEMANTIC", "METRICS")]
    public void OtherReferences_PassUnchanged(string domain, string schema, string table)
    {
        var id = new TableIdentifier(domain, schema, table);

        CatalogObjectNames.ExpandSemanticSqlReference(id, "pg", TenantA).ShouldBe(id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WithoutTenant_NothingIsMapped()
    {
        var id = new TableIdentifier("pg", "semantic", "sales");

        CatalogObjectNames.ExpandSemanticSqlReference(id, "pg", default).ShouldBe(id);
    }
}
