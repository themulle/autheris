namespace Autheris.Tests.Unit.DataSources;

using Autheris.Application.DataSources;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>The one decision whether a data source is enabled for every channel.</summary>
[Trait("Category", "Security")]
public sealed class DataSourceEnablementTests
{
    private static GatewayOptions Options(string defaultName = "main", params string[] allowlist) => new()
    {
        WebSql = new WebSqlOptions { DefaultDataSourceName = defaultName },
        DataSources = new SqlDataSourceOptions { Allowlist = [.. allowlist] }
    };

    [Fact]
    public void DefaultSource_EmptyList_IsEnabled()
    {
        DataSourceEnablement.TryResolveEnabled(Options(), "MAIN", out var resolved).ShouldBeTrue();
        resolved.ShouldBe("main");
        DataSourceEnablement.TryResolveEnabled(Options(), null, out var blank).ShouldBeTrue();
        blank.ShouldBe("main");
    }

    [Fact]
    public void NonDefaultSource_EmptyList_IsDenied()
    {
        DataSourceEnablement.TryResolveEnabled(Options(), "sales", out var resolved).ShouldBeFalse();
        resolved.ShouldBeEmpty();
    }

    [Fact]
    public void MappingKeyNotListed_IsDenied()
    {
        var options = Options();
        options.WebSql.DataSourceMappings["sales"] = "pgdata";
        options.DataSources.Connections["pgdata"] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "x" };

        DataSourceEnablement.IsEnabled(options, "sales").ShouldBeFalse();
        DataSourceEnablement.IsEnabled(options, "pgdata").ShouldBeFalse();
    }

    [Fact]
    public void CaseVariantOfListed_IsEnabledWithCanonicalSpelling()
    {
        DataSourceEnablement.TryResolveEnabled(Options("main", "Sales"), "SALES", out var resolved).ShouldBeTrue();
        resolved.ShouldBe("Sales");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void BlankOrWhitespaceListEntry_IsNotAWildcard(string entry)
    {
        var options = Options("main", entry, "sales");

        DataSourceEnablement.IsEnabled(options, "other").ShouldBeFalse();
        DataSourceEnablement.IsEnabled(options, entry.Length == 0 ? "x" : " x ").ShouldBeFalse();
        DataSourceEnablement.IsEnabled(options, "sales").ShouldBeTrue();
        DataSourceEnablement.EnabledNames(options).ShouldBe(["main", "sales"]);
    }

    [Theory]
    [InlineData("*")]
    [InlineData("sal*")]
    [InlineData("?")]
    public void WildcardEntry_MatchesNothing(string entry)
    {
        var options = Options("main", entry);

        DataSourceEnablement.IsEnabled(options, "sales").ShouldBeFalse();
        DataSourceEnablement.IsEnabled(options, "main2").ShouldBeFalse();
        DataSourceEnablement.IsEnabled(options, "x").ShouldBeFalse();
    }

    [Fact]
    public void NullOptions_IsDenied()
    {
        DataSourceEnablement.TryResolveEnabled(null, "main", out var resolved).ShouldBeFalse();
        resolved.ShouldBeEmpty();
        DataSourceEnablement.TryResolveEnabled(null, null, out _).ShouldBeFalse();
    }

    [Fact]
    public void OversizeName_IsDenied()
    {
        string name = new('a', DataSourceEnablement.MaxNameLength + 1);

        DataSourceEnablement.IsEnabled(Options("main", name), name).ShouldBeFalse();
        DataSourceEnablement.IsEnabled(Options(name), name).ShouldBeFalse();
    }
}
