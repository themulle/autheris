namespace Autheris.Tests.Unit.Sql;

using System;
using Autheris.Application.Sql.Paging;
using FluentAssertions;
using TrinoSqlEngine;
using Xunit;

public sealed class WebSqlPageabilityTests
{
    private static string? Reason(string sql) => WebSqlPageability.UnavailableReason(FastSqlEngine.Default.Analyze(sql.AsMemory()));

    [Fact]
    public void OrderByWithoutLimit_IsPageable() => Reason("SELECT id FROM demo.main.t ORDER BY id").Should().BeNull();

    [Fact]
    public void Limit_StatementHasLimit() => Reason("SELECT id FROM demo.main.t ORDER BY id LIMIT 5").Should().Be(WebSqlPageability.StatementHasLimit);

    [Fact]
    public void Offset_StatementHasLimit() => Reason("SELECT id FROM demo.main.t ORDER BY id OFFSET 5").Should().Be(WebSqlPageability.StatementHasLimit);

    [Fact]
    public void NoOrderBy_OrderByRequired() => Reason("SELECT id FROM demo.main.t").Should().Be(WebSqlPageability.OrderByRequired);

    [Fact]
    public void TwoCatalogs_Federated() =>
        Reason("SELECT a.id FROM c1.main.t a JOIN c2.main.t b ON a.id = b.id ORDER BY a.id").Should().Be(WebSqlPageability.Federated);
}
