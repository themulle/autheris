namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using Autheris.Application.Security;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Cost;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>#1924: base-path preservation of the outbound policy, the wire-name rules and the HTTP row bound of the statement cost.</summary>
[Trait("Category", "Security")]
public sealed class Issue1924OutboundAndCostBoundTests
{
    [Theory]
    [InlineData("https://host.example.com/app/prefix", "/api.php?action=x", "https://host.example.com/app/prefix/api.php?action=x")]
    [InlineData("https://host.example.com/app/prefix/", "api.php", "https://host.example.com/app/prefix/api.php")]
    [InlineData("https://host.example.com", "/api.php", "https://host.example.com/api.php")]
    public void PreserveBasePath_KeepsTheLastBaseSegment(string baseUrl, string path, string expected)
    {
        OutboundPathPolicy.TryBuild(new Uri(baseUrl), path, preserveBasePath: true, allowDotSegments: false, out var target, out _).ShouldBeTrue();
        target!.ToString().ShouldBe(expected);
    }

    [Theory]
    [InlineData("%2e%2e/%2e%2e/etc/passwd")]
    [InlineData("..%2f..%2fetc")]
    [InlineData("//evil.example.com/x")]
    [InlineData("https://evil.example.com/x")]
    public void PreserveBasePath_NeverLeavesTheBasePathOrAuthority(string path)
    {
        if (OutboundPathPolicy.TryBuild(new Uri("https://host.example.com/app/prefix"), path, preserveBasePath: true, allowDotSegments: false, out var target, out _))
        {
            target!.Host.ShouldBe("host.example.com");
            target.AbsolutePath.ShouldStartWith("/app/prefix/");
        }
    }

    [Theory]
    [InlineData("devices[]", true, "devices")]
    [InlineData("filter[status]", true, "filter_status")]
    [InlineData("a[b][]", true, "a_b")]
    [InlineData("dev ices", false, "")]
    [InlineData("x[]=y", false, "")]
    [InlineData("a[b][c][d]", false, "")]
    [InlineData("a&b", false, "")]
    public void WireNames_AreStrict_AndDeriveCleanArgumentNames(string wire, bool valid, string argument)
    {
        HttpEndpointParameterRules.IsValidWireName(wire).ShouldBe(valid);
        HttpEndpointParameterRules.TryDeriveArgumentName(wire, out var derived).ShouldBe(valid);
        derived.ShouldBe(argument);
    }

    [Fact]
    public void ReservedWireName_IsNeverACallerArgument()
    {
        var endpoint = new HttpEndpointDescriptor
        {
            BaseUrl = "https://h.example.com",
            PathTemplate = "/x",
            Parameters =
            [
                new HttpEndpointParameter("tenant", HttpParameterLocation.Query, WireName: "tenant_id[]"),
                new HttpEndpointParameter("ok", HttpParameterLocation.Query, WireName: "ok[]")
            ]
        };

        HttpEndpointParameterRules.ResolveEffectiveParameters(endpoint).ShouldHaveSingleItem().Name.ShouldBe("ok");
    }

    [Theory]
    [InlineData(25, null, 25L)]
    [InlineData(null, 5, 500L)]
    [InlineData(null, null, null)]
    public async System.Threading.Tasks.Task RowBound_FromExpectedRowsOrPages(int? expectedRows, int? maxPages, long? bound)
    {
        var table = HttpTable(expectedRows, maxPages);
        var metadata = await FastSqlEngine.Default.AnalyzeAsync("SELECT id FROM jobs.api.lookup".AsMemory());

        HttpTableRowBound.For(metadata, [table]).ShouldBe(bound);
    }

    [Fact]
    public async System.Threading.Tasks.Task RowBound_IsPricedAndEnforcedAlike_AndNeverRaisesTheLimit()
    {
        var options = new GatewayOptions();
        var webSql = new WebSqlOptions();
        var metadata = await FastSqlEngine.Default.AnalyzeAsync("SELECT id FROM jobs.api.lookup".AsMemory());
        var unbounded = SqlRowLimit.For(webSql);
        var bounded = HttpTableRowBound.Apply(unbounded, HttpTableRowBound.For(metadata, [HttpTable(25, null)]));

        bounded.Effective(null).ShouldBe(25);
        bounded.Effective(1000).ShouldBe(25);
        WebSqlStatementCost.Estimate(metadata, bounded, null, null, options)
            .ShouldBeLessThan(WebSqlStatementCost.Estimate(metadata, unbounded, null, null, options));

        var large = HttpTableRowBound.Apply(new SqlRowLimit(10, 10), 1_000_000);
        large.Effective(null).ShouldBe(10);
        HttpTableRowBound.Apply(unbounded, null).ShouldBe(unbounded);
    }

    [Fact]
    public async System.Threading.Tasks.Task RowBound_DoesNotApplyToJoinsOrSqlTables()
    {
        var join = await FastSqlEngine.Default.AnalyzeAsync("SELECT a.id FROM jobs.api.lookup a JOIN src.md.crane c ON a.id = c.id".AsMemory());
        HttpTableRowBound.For(join, [HttpTable(25, null), HttpTable(25, null)]).ShouldBeNull();

        var cteSelfJoin = await FastSqlEngine.Default.AnalyzeAsync("WITH a AS (SELECT id FROM jobs.api.lookup) SELECT x.id FROM a x CROSS JOIN a y".AsMemory());
        HttpTableRowBound.For(cteSelfJoin, [HttpTable(25, null)]).ShouldBeNull();

        var union = await FastSqlEngine.Default.AnalyzeAsync("SELECT id FROM jobs.api.lookup UNION ALL SELECT id FROM jobs.api.lookup".AsMemory());
        HttpTableRowBound.For(union, [HttpTable(25, null)]).ShouldBeNull();

        var single = await FastSqlEngine.Default.AnalyzeAsync("SELECT id FROM jobs.api.lookup".AsMemory());
        var sqlTable = HttpTable(25, null);
        sqlTable = sqlTable with { Table = sqlTable.Table with { DataSourceType = DataSourceType.Sql } };
        HttpTableRowBound.For(single, [sqlTable]).ShouldBeNull();
    }

    private static TableMetadata HttpTable(int? expectedRows, int? maxPages) => new()
    {
        Identifier = new TableIdentifier("jobs", "api", "lookup"),
        Table = new Table
        {
            SourceName = "jobs",
            SchemaName = "api",
            TableName = "lookup",
            DataSourceType = DataSourceType.HttpDeclarative,
            IsActive = true,
            HttpEndpoint = new HttpEndpointDescriptor
            {
                BaseUrl = "https://h.example.com",
                PathTemplate = "/x",
                ExpectedRows = expectedRows,
                Pagination = maxPages is { } pages
                    ? new HttpPaginationConfig(HttpPaginationStrategy.PageNumber, DefaultPageSize: 100, MaxPages: pages)
                    : null
            }
        },
        Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
    };
}
