namespace Autheris.Tests.Unit.VirtualFilters;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>VF-01: a SQL virtual filter definition is one flat query with unambiguous qualifiers, so no inner alias can shadow an outer conjunct.</summary>
[Trait("Category", "Security")]
public sealed class SqlFilterCompilerNestedQueryTests
{
    private static TableMetadata Table(string schema, string table, params string[] columns) => new()
    {
        Identifier = new TableIdentifier("lwetem_prod", schema, table),
        Table = new Table { SourceName = "lwetem_prod", SchemaName = schema, TableName = table, SourceType = nameof(DatabaseDialect.PostgreSql), IsActive = true },
        Columns = columns.Select(c => new TableColumn { ColumnName = c }).ToList()
    };

    private static VirtualFilter SqlFilter(string sql) => new()
    {
        Name = "nested_sql",
        Source = "lwetem_prod",
        Sql = sql
    };

    private static IReadOnlyList<TableMetadata> Catalog() =>
    [
        Table("conf", "client", "id", "client_id"),
        Table("md", "crane", "id", "client_id")
    ];

    private const string Prefix = "from conf.client client where client.id = 1 and ";

    [Fact]
    public void Validate_InSubqueryReusingOuterAlias_Rejected() =>
        Should.Throw<ArgumentException>(() => SqlFilterCompiler.Validate(SqlFilter(
            Prefix + "target.client_id in (select client.client_id from conf.client client where client.id = 2)"), Catalog()));

    [Fact]
    public void Validate_ExistsSubquery_Rejected() =>
        Should.Throw<ArgumentException>(() => SqlFilterCompiler.Validate(SqlFilter(
            Prefix + "target.client_id = client.client_id and exists (select 1 from md.crane crane where crane.client_id = client.client_id)"), Catalog()));

    [Fact]
    public void Validate_ScalarSubquery_Rejected() =>
        Should.Throw<ArgumentException>(() => SqlFilterCompiler.Validate(SqlFilter(
            Prefix + "target.client_id = (select max(crane.client_id) from md.crane crane)"), Catalog()));

    [Fact]
    public void Validate_DerivedTableInFrom_Rejected() =>
        Should.Throw<ArgumentException>(() => SqlFilterCompiler.Validate(SqlFilter(
            "from (select * from conf.client) client where client.id = 1 and target.client_id = client.client_id"), Catalog()));

    [Fact]
    public void Validate_SelfJoinWithoutAliases_Rejected() =>
        Should.Throw<ArgumentException>(() => SqlFilterCompiler.Validate(SqlFilter(
            "from conf.client join conf.client on conf.client.id = conf.client.id where client.id = 1 and target.client_id = client.client_id"), Catalog()));

    [Fact]
    public void Validate_AliasEqualsOtherTableName_Rejected() =>
        Should.Throw<ArgumentException>(() => SqlFilterCompiler.Validate(SqlFilter(
            "from conf.client c join md.crane client on client.client_id = c.client_id where c.id = 1 and target.client_id = c.client_id"), Catalog()));

    [Fact]
    public void Compile_StoredDefinitionWithSubquery_ThrowsInvalidOperation() =>
        Should.Throw<InvalidOperationException>(() => SqlFilterCompiler.Compile(SqlFilter(
            Prefix + "target.client_id in (select client.client_id from conf.client client where client.id = 2)"),
            DatabaseDialect.PostgreSql));

    [Fact]
    public void Validate_JoinWithConjunctsOnBothTables_Accepted() =>
        SqlFilterCompiler.Validate(SqlFilter(
            "from conf.client client join md.crane crane on crane.client_id = client.client_id " +
            "where client.id = 1 and crane.id = 2 and target.client_id = client.client_id"), Catalog()).ShouldNotBeNull();
}
