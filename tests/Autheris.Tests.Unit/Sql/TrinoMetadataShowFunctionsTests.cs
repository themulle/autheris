namespace Autheris.Tests.Unit.Sql;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Unit.Sql.Functions;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Sql.Functions.FunctionReferenceFixtures;

/// <summary>SHOW FUNCTIONS over the Trino metadata handler (same visibility rules as SHOW TABLES).</summary>
public sealed class TrinoMetadataShowFunctionsTests
{
    private static readonly Autheris.Domain.Model.TableMetadata Mssql = SqlTable("erp", "invoices", "SqlServer");
    private static readonly Autheris.Domain.Model.TableMetadata Secret = SqlTable("hr", "salaries");

    private static Task<Autheris.Application.Sql.Interfaces.GovernedSqlResult?> RunAsync(string sql)
    {
        var catalog = new[] { Mssql, Secret };
        var repo = Wp0.Tables(catalog);
        var consents = Wp0.Consents(Wp0.Allow(Mssql.Identifier, "S-1-5-21-USER", Tenant, "id"));
        return TrinoMetadataQueryHandler.TryExecuteAsync(
            sql, User(), Tenant, repo, consents, Options(), null, TrinoMetadataVisibilityFakes.AllowAll(catalog), null, new AllAvailable());
    }

    [Fact]
    public async Task ShowFunctions_NoSource_ListsCore()
    {
        var result = await RunAsync("SHOW FUNCTIONS LIKE 'upper'");

        result.ShouldNotBeNull();
        result.Rows.ShouldNotBeEmpty();
        result.Rows.ShouldAllBe(r => (string)r["Scope"]! == "core");
    }

    [Fact]
    public async Task ShowFunctions_VisibleSource_ListsSourceFunctions()
    {
        var result = await RunAsync("SHOW FUNCTIONS FROM erp LIKE 'dateadd'");

        result.ShouldNotBeNull();
        result.Rows.Select(r => (string)r["Function"]!).Distinct().ShouldBe(["dateadd"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ShowFunctions_InvisibleOrUnknownSource_IsOneFixedDenial()
    {
        var invisible = await Should.ThrowAsync<WebSqlTableDeniedException>(() => RunAsync("SHOW FUNCTIONS FROM hr"));
        var unknown = await Should.ThrowAsync<WebSqlTableDeniedException>(() => RunAsync("SHOW FUNCTIONS FROM nothing"));

        invisible.Message.ShouldBe(unknown.Message);
        invisible.Message.ShouldBe(TrinoMetadataQueryHandler.FunctionSourceDeniedMessage);
    }

    [Fact]
    public async Task ShowTables_StillListsOnlyVisibleTables()
    {
        var result = await RunAsync("SHOW TABLES");

        result.ShouldNotBeNull();
        result.Rows.Select(r => (string)r["Table"]!).ShouldBe(["invoices"]);
    }
}
