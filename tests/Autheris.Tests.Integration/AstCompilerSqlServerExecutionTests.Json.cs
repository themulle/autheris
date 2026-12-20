namespace Autheris.Tests.Integration;

using System;
using System.Linq;
using System.Threading.Tasks;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>#2011 L-2: JSON_VALUE/JSON_EXISTS on SQL Server answer NULL/FALSE for input that is not JSON instead of raising error 13609.</summary>
public sealed partial class AstCompilerSqlServerExecutionTests
{
    [Fact]
    public async Task JsonValue_OnMalformedInput_IsNull_AndValidInputStillAnswers()
    {
        if (!_db.IsAvailable) return;
        var rows = await RunAsync("SELECT id, JSON_VALUE(email, '$.a'), JSON_VALUE('{\"a\":\"' || status || '\"}', '$.a'), status FROM orders ORDER BY id");

        rows.ShouldNotBeEmpty();
        rows.ShouldAllBe(r => r[1] == null);
        rows.ShouldAllBe(r => Equals(r[2], r[3]));
    }

    [Fact]
    public async Task JsonExists_OnMalformedInput_IsFalse_AndNullInputStaysNull()
    {
        if (!_db.IsAvailable) return;
        // JSON_EXISTS emits JSON_PATH_EXISTS, which exists from SQL Server 2022 on
        if (await ProductMajorVersionAsync() < 16) return;
        _sqlServerVersion = SqlServerVersion.Sql2022;
        var all = await RunAsync("SELECT id, email FROM orders ORDER BY id");
        var withEmail = all.Where(r => r[1] != null).Select(r => Convert.ToInt32(r[0])).ToList();

        (await RunAsync("SELECT id FROM orders WHERE JSON_EXISTS(email, '$.a')")).ShouldBeEmpty();
        var notExists = await RunAsync("SELECT id FROM orders WHERE NOT JSON_EXISTS(email, '$.a') ORDER BY id");
        notExists.Select(r => Convert.ToInt32(r[0])).ToList().ShouldBe(withEmail);
    }
}
