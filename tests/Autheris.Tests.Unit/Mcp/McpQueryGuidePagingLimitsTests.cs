namespace Autheris.Tests.Unit.Mcp;

using System;
using System.IO;
using System.Linq;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Paging;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>
/// #1831: the paging rules of <c>sql.md</c> state the limits the engine enforces (page size, offset window, token lifetime, the inspection budget of
/// agent answers), all taken from the same constants and options, so text and behaviour cannot drift apart.
/// </summary>
public sealed class McpQueryGuidePagingLimitsTests
{
    private static string PagingSection(WebSqlOptions webSql)
    {
        var guide = McpQueryGuideBuilder.Build(ReadPathSwitches.From(new GatewayOptions()), new GraphQLOptions(), webSqlOptions: webSql);
        var start = guide.IndexOf("### Paging (`page`, `next`)", StringComparison.Ordinal);
        start.ShouldBeGreaterThanOrEqualTo(0);
        var end = guide.IndexOf("\n### ", start + 1, StringComparison.Ordinal);
        return end < 0 ? guide[start..] : guide[start..end];
    }

    [Theory]
    [InlineData(7_777L, 7_777L)]
    [InlineData(250_000L, WebSqlPageTokenCodec.MaxPageSize)]
    [InlineData(0L, WebSqlPageTokenCodec.MaxPageSize)]
    public void Paging_section_states_the_page_size_the_endpoint_accepts_and_a_token_can_carry(long maxAllowedRows, long expected)
    {
        var webSql = new WebSqlOptions { Enabled = true, MaxAllowedRows = maxAllowedRows };

        WebSqlPagingLimits.MaxPageSize(webSql).ShouldBe(expected);
        PagingSection(webSql).ShouldContain($"(1 to {expected})");
    }

    [Fact]
    public void Paging_section_states_the_offset_window_the_token_lifetime_and_the_agent_inspection_budget()
    {
        var section = PagingSection(new WebSqlOptions { Enabled = true, Paging = new WebSqlPagingOptions { MaxOffset = 4_321, TokenLifetimeMinutes = 9 } });

        section.ShouldContain("(0 to 4321,");
        section.ShouldContain("exceed 4321");
        section.ShouldContain("expires after 9 minutes");
        section.ShouldContain($"at most {SemanticPromptGuardrail.MaxInspectedChars} characters of text values");
    }

    [Fact]
    public void Feature_doc_paging_section_states_the_engine_limits()
    {
        var doc = File.ReadAllText(Path.Combine(RepoRoot(), "docs", "features", "f-data-02-governed-websql.md"));
        var start = doc.IndexOf("#### 4.5.4 Paging", StringComparison.Ordinal);
        start.ShouldBeGreaterThanOrEqualTo(0);
        var section = doc[start..doc.IndexOf("#### 4.5.5", start, StringComparison.Ordinal)];

        section.ShouldContain($"never above {WebSqlPageTokenCodec.MaxPageSize}");
        section.ShouldContain($"at most {WebSqlPageTokenCodec.MaxTokenLength} characters");
        section.ShouldContain($"`Paging:MaxOffset`, {new WebSqlPagingOptions().MaxOffset}");
        section.ShouldContain($"at most {SemanticPromptGuardrail.MaxInspectedChars} characters of text values");
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    [Fact]
    public void Default_paging_limits_are_consistent_with_the_token_codec()
    {
        var defaults = new WebSqlOptions();

        WebSqlPagingLimits.MaxPageSize(defaults).ShouldBe(defaults.MaxAllowedRows);
        new[] { 10_000, 9_999 }.All(size => size <= WebSqlPagingLimits.MaxPageSize(defaults)).ShouldBeTrue();
    }
}
