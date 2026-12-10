namespace Autheris.Tests.Integration;

using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading.Tasks;
using Microsoft.Data.SqlClient;
using Shouldly;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// #1807: a caller parameter (alone, in a || chain or in CONCAT) is a LIKE pattern on SQL Server. The value stays bound; '[' in it is
/// literal text (never a character class), '%' and '_' are wildcards and '\' is literal.
/// </summary>
public sealed partial class AstCompilerSqlServerExecutionTests
{
    /// <summary>Created by <see cref="AstCompilerSqlServerFixture"/> together with the other tables.</summary>
    internal const string SerialsDdl = """

        CREATE TABLE dbo.Serials (Id int NOT NULL PRIMARY KEY, TenantId nvarchar(64) COLLATE SQL_Latin1_General_CP1_CI_AS NOT NULL, Serial nvarchar(40) NOT NULL);
        INSERT dbo.Serials VALUES
            (1, N'acme', N'KR-1234'), (2, N'acme', N'KR-9999'), (3, N'acme', N'abc[a-z]def'), (4, N'acme', N'abcxdef'),
            (5, N'acme', N'12%off'), (6, N'other', N'X12'), (7, N'acme', N'back\slash');
        """;

    private static readonly TableCatalogEntry SerialsEntry = new(
        new TableIdentity("dbo", "Serials"),
        ImmutableArray.Create(new CatalogColumn("Id", "int"), new CatalogColumn("TenantId", "nvarchar(64)"), new CatalogColumn("Serial", "nvarchar(40)")),
        "TenantId",
        1);

    private Task<List<object?[]>> RunSerialsAsync(string sql, string value) =>
        RunAsync(sql, "acme", new Dictionary<string, object?> { ["p"] = value });

    [Fact]
    public async Task SqlServer_LikeParameter_ContainsValue_ReturnsTheTenantsMatchingRows()
    {
        if (!_db.IsAvailable) return;

        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE __param_p", "%12%")).ShouldBe(new List<int> { 1, 5 });
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE '%' || __param_p || '%'", "12")).ShouldBe(new List<int> { 1, 5 });
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE concat('%', __param_p, '%')", "12")).ShouldBe(new List<int> { 1, 5 });
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial NOT LIKE __param_p", "%12%")).ShouldBe(new List<int> { 2, 3, 4, 7 });
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE __param_p", "KR-____")).ShouldBe(new List<int> { 1, 2 });
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SqlServer_LikeParameter_BracketValueMatchesOnlyLiteralText()
    {
        if (!_db.IsAvailable) return;

        // Counter-check: as a character class, "%[a-z]%" would match every row with a lower-case letter (3, 4, 5, 7).
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE __param_p", "%[a-z]%")).ShouldBe(new List<int> { 3 });
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE '%' || __param_p || '%'", "[a-z]")).ShouldBe(new List<int> { 3 });
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE concat('%', __param_p)", "[a-z]def")).ShouldBe(new List<int> { 3 });
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE __param_p", "abc[x]def")).ShouldBeEmpty();
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE __param_p", "%\\s%")).ShouldBe(new List<int> { 7 });
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SqlServer_LikeParameter_InjectionValue_IsInertData()
    {
        if (!_db.IsAvailable) return;

        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE __param_p", "%'; DROP TABLE dbo.Serials;--")).ShouldBeEmpty();
        Ids(await RunSerialsAsync("SELECT id FROM serials WHERE serial LIKE '%' || __param_p || '%'", "]') OR 1=1 --")).ShouldBeEmpty();

        await using var conn = new SqlConnection(_db.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM dbo.Serials";
        ((int)(await cmd.ExecuteScalarAsync())!).ShouldBe(7);
    }

    [Fact]
    public async Task SqlServer_LikeParameter_OtherTenantRowsNeverMatch()
    {
        if (!_db.IsAvailable) return;

        Ids(await RunAsync("SELECT id FROM serials WHERE serial LIKE __param_p", "other", new Dictionary<string, object?> { ["p"] = "%12%" }))
            .ShouldBe(new List<int> { 6 });
    }
}
