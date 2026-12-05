namespace Autheris.Tests.Unit.Sql.Functions;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Functions;
using Xunit;

/// <summary>The catalog documents exactly the names the allowlists permit, and its loader rejects anything malformed.</summary>
public sealed class SqlFunctionCatalogConsistencyTests
{
    internal static readonly TargetSqlDialect[] Admitted =
        [TargetSqlDialect.PostgreSql, TargetSqlDialect.SqlServer, TargetSqlDialect.Oracle, TargetSqlDialect.Databricks];

    internal static HashSet<string> PermittedNames()
    {
        var names = new HashSet<string>(SqlFunctionAllowlists.Federated, StringComparer.OrdinalIgnoreCase);
        foreach (var d in Admitted) names.UnionWith(SqlFunctionAllowlists.EffectiveWebSql(d, null));
        return names;
    }

    [Fact]
    public void Catalog_ListsEveryPermittedName_AndNothingElse()
    {
        var permitted = PermittedNames();
        var documented = SqlFunctionCatalog.Functions.Keys.ToHashSet(StringComparer.Ordinal);

        permitted.Except(documented).Order().ShouldBeEmpty("permitted names without a catalog entry");
        documented.Except(permitted).Order().ShouldBeEmpty("catalog entries that no allowlist permits");
        documented.Count.ShouldBe(171);
    }

    [Fact]
    public void Catalog_EntriesAreCompleteLowerCaseAndNeverDenylistedOrTimeZone()
    {
        foreach (var entry in SqlFunctionCatalog.Functions.Values)
        {
            entry.Name.ShouldBe(entry.Name.ToLowerInvariant());
            entry.Description.ShouldNotBeNullOrWhiteSpace(entry.Name);
            SqlFunctionPolicy.IsDeniedByDefault(entry.Name).ShouldBeFalse(entry.Name);
            if (SqlFunctionAllowlists.IsTimeZoneFunctionName(entry.Name)) entry.Name.ShouldBe("convert_timezone");
        }

        SqlFunctionCatalog.Constructs.Select(static c => c.Name).ShouldBe(
        [
            "CAST", "EXTRACT", "CASE", "TRIM(... FROM ...)", "SUBSTRING(... FROM ...)", "POSITION(... IN ...)", "CURRENT_DATE",
            "CURRENT_TIMESTAMP", "@name", "IN (@list)"
        ]);
    }

    [Fact]
    public void Catalog_CoreEntriesHaveSignatureAndExample()
    {
        var core = SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.CoreOnly(), Admitted, null, true).Functions;

        core.Length.ShouldBe(60);
        foreach (var f in core)
        {
            f.Example.ShouldNotBeNullOrWhiteSpace(f.Name);
            f.Signatures.ShouldNotBeEmpty(f.Name);
        }
    }

    [Fact]
    public void Catalog_IsSortedByName()
    {
        var names = SqlFunctionCatalog.Functions.Keys.ToArray();
        // FrozenDictionary does not keep the file order; the file order is checked on the raw file.
        using var stream = typeof(SqlFunctionCatalog).Assembly.GetManifestResourceStream("TrinoSqlEngine.Functions.function-catalog.json")!;
        using var doc = System.Text.Json.JsonDocument.Parse(stream);
        var fileOrder = doc.RootElement.GetProperty("functions").EnumerateArray().Select(static e => e.GetProperty("name").GetString()!).ToArray();
        fileOrder.ShouldBe(fileOrder.Order(StringComparer.Ordinal).ToArray());
        fileOrder.Length.ShouldBe(names.Length);
    }

    private const string Valid = """{"version":1,"functions":[{"name":"abs","kind":"scalar","description":"Absolute value."}],"constructs":[]}""";

    [Fact]
    public void Parse_ValidCatalog_Loads()
    {
        var loaded = Parse(Valid);

        loaded.Functions.Keys.ShouldBe(["abs"]);
        loaded.Functions["abs"].Kind.ShouldBe(SqlFunctionKind.Scalar);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("""{"version":1,"functions":[{"name":"abs","kind":"scalar","description":"x","scope":"core"}],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"abs","kind":"scalar","description":"x"},{"name":"abs","kind":"scalar","description":"y"}],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"ABS","kind":"scalar","description":"x"}],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"abs","kind":"scalar","description":""}],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"abs","kind":"scalar"}],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"abs","kind":"table","description":"x"}],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"","kind":"scalar","description":"x"}],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"abs","name":"abs","kind":"scalar","description":"x"}],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"abs","kind":"scalar","description":"x","example":" "}],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"abs","kind":"scalar","description":"x","signatures":[{"args":["bigint"]}]}],"constructs":[]}""")]
    [InlineData("""{"version":2,"functions":[],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[]}""")]
    [InlineData("""{"version":1,"functions":[],"constructs":[{"name":"CAST","syntax":"","description":"x"}]}""")]
    [InlineData("""{"version":1,"functions":[],"constructs":[],"extra":1}""")]
    [InlineData("""{"version":1,"functions":[null],"constructs":[]}""")]
    [InlineData("""{"version":1,"functions":[],"constructs":[null]}""")]
    [InlineData("""{"version":1,"functions":[{"name":"abs","kind":"scalar","description":"x","signatures":[null]}],"constructs":[]}""")]
    [InlineData("not json")]
    public void Load_InvalidCatalog_FailsClosed(string json)
    {
        Should.Throw<InvalidOperationException>(() => Parse(json));
    }

    private static (int Version, System.Collections.Frozen.FrozenDictionary<string, SqlFunctionCatalogEntry> Functions, System.Collections.Immutable.ImmutableArray<SqlConstructEntry> Constructs) Parse(string json)
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        return SqlFunctionCatalog.Parse(stream);
    }
}
