namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using Autheris.Application.Sql;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>The extracted tenant-column rule behaves exactly like the inline rule the rewriter and the tree service used before.</summary>
[Trait("Category", "Security")]
public sealed class TenantColumnScopeTests
{
    private static TableMetadata Meta(DataSourceType kind, string sourceType, bool tenantColumn) => new()
    {
        Identifier = new TableIdentifier("default", "dbo", "orders"),
        Table = new Table { SourceName = "default", SchemaName = "dbo", TableName = "orders", SourceType = sourceType, DataSourceType = kind },
        Columns = (tenantColumn ? new[] { "id", "tenant_id" } : ["id"]).Select(c => new TableColumn { ColumnName = c }).ToList()
    };

    /// <summary>The expression the rewriter evaluated inline before the extraction.</summary>
    private static string? Legacy(TableMetadata table, SqlDataSourceOptions options)
    {
        var executable = table.Table.DataSourceType == DataSourceType.Sql &&
                         DatabaseDialectExtensions.TryParseDialect(table.Table.SourceType, out var dialect) &&
                         Autheris.Application.Sql.SqlDialectMapper.IsExecutable(dialect);
        return !executable ? null : TableMetadata.RequireTenantColumnOrThrow(table, options.RequireTenantColumn, options.TenantColumnExemptTables);
    }

    public static IEnumerable<object[]> Matrix() =>
        from kind in new[] { DataSourceType.Sql, DataSourceType.HttpDeclarative }
        from source in new[] { "PostgreSQL", "Unknown" }
        from tenant in new[] { true, false }
        from required in new[] { true, false }
        from exempt in new[] { true, false }
        select new object[] { kind, source, tenant, required, exempt };

    [Theory]
    [MemberData(nameof(Matrix))]
    public void Resolve_MatchesLegacyInlineRule(DataSourceType kind, string source, bool tenant, bool required, bool exempt)
    {
        var table = Meta(kind, source, tenant);
        var options = new SqlDataSourceOptions { RequireTenantColumn = required, TenantColumnExemptTables = exempt ? ["dbo.orders"] : [] };

        string? expected = null;
        Exception? expectedError = null;
        try
        {
            expected = Legacy(table, options);
        }
        catch (SecurityException ex)
        {
            expectedError = ex;
        }

        if (expectedError is not null)
        {
            Should.Throw<SecurityException>(() => TenantColumnScope.Resolve(table, options));
        }
        else
        {
            TenantColumnScope.Resolve(table, options).ShouldBe(expected);
        }
    }

    [Fact]
    public void Require_IgnoresTheExecutableRule_LikeTheTreeService()
    {
        var table = Meta(DataSourceType.HttpDeclarative, "Unknown", tenantColumn: true);

        TenantColumnScope.Require(table, new SqlDataSourceOptions()).ShouldBe("tenant_id");
        TenantColumnScope.Resolve(table, new SqlDataSourceOptions()).ShouldBeNull();
    }

    [Theory]
    [InlineData(DataSourceType.Sql, "PostgreSQL", true, DatabaseDialect.PostgreSql)]
    [InlineData(DataSourceType.HttpDeclarative, "PostgreSQL", false, DatabaseDialect.PostgreSql)]
    [InlineData(DataSourceType.Sql, "Unknown", false, default(DatabaseDialect))]
    public void IsExecutableSqlTable_OutDialect_AgreesWithTheOverloadAndTheParsedDialect(
        DataSourceType kind, string source, bool expected, DatabaseDialect expectedDialect)
    {
        var table = Meta(kind, source, tenantColumn: true);

        TenantColumnScope.IsExecutableSqlTable(table, out var dialect).ShouldBe(expected);

        dialect.ShouldBe(expectedDialect);
        TenantColumnScope.IsExecutableSqlTable(table).ShouldBe(expected);
    }
}
