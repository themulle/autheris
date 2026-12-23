using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>
/// Oracle NUMBER results carry up to 40 significant digits. Every read path of the gateway connection returns them rounded to the
/// precision of <see cref="decimal"/>; a value outside the range of <see cref="decimal"/> is an error, never a wrong value.
/// </summary>
[Collection(OracleCollection.Name)]
[Trait("Category", "Oracle")]
public sealed class OracleNumberPrecisionTests : IDisposable
{
    private const string Table = "NUMPREC_T";
    private readonly Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> _host;
    private readonly ISqlConnectionFactory _connections;
    private readonly DataSourceConnectionOptions _options;

    public OracleNumberPrecisionTests(AstCompilerOracleFixture fixture)
    {
        _host = OracleGatewayHost.Create(fixture, nameof(OracleNumberPrecisionTests));
        _connections = _host.Services.GetRequiredService<ISqlConnectionFactory>();
        _options = _host.Services.GetRequiredService<IOptions<GatewayOptions>>().Value.DataSources!.Connections![OracleGatewayHost.Source];
    }

    public void Dispose() => _host.Dispose();

    [Fact]
    public async Task Reader_RoundsNonTerminatingResults_OnEveryAccessor()
    {
        await using var conn = await _connections.CreateOpenConnectionAsync(_options);
        foreach (var (sql, expected) in new[]
        {
            ("SELECT AVG(v) FROM (SELECT 1 v FROM DUAL UNION ALL SELECT 1 FROM DUAL UNION ALL SELECT 2 FROM DUAL)", 1.3333333333333333333333333333m),
            ("SELECT STDDEV(v) FROM (SELECT 10.25 v FROM DUAL UNION ALL SELECT 20.25 FROM DUAL)", 7.0710678118654752440084436210m),
            ("SELECT 1/3 FROM DUAL", 0.3333333333333333333333333333m),
        })
        {
            foreach (var accessor in new[] { "GetValue", "GetValues", "GetFieldValue", "GetDecimal", "Scalar" })
            {
                var actual = await ReadAsync(conn, sql, accessor);
                Math.Abs(actual - expected).ShouldBeLessThan(0.000000000000001m, $"{accessor}: {sql}");
            }
        }
    }

    [Fact]
    public async Task Reader_RoundsStoredValueWithThirtyEightDigits()
    {
        await using var conn = await _connections.CreateOpenConnectionAsync(_options);
        await ExecAsync(conn, $"BEGIN EXECUTE IMMEDIATE 'DROP TABLE {Table}'; EXCEPTION WHEN OTHERS THEN NULL; END;");
        await ExecAsync(conn, $"CREATE TABLE {Table} (V NUMBER(38,20))");
        await ExecAsync(conn, $"INSERT INTO {Table} VALUES (123456789012345678.12345678901234567891)");
        var actual = await ReadAsync(conn, $"SELECT V FROM {Table}", "GetValue");
        Math.Abs(actual - 123456789012345678.1234567890m).ShouldBeLessThan(0.0000001m);
    }

    [Fact]
    public async Task Reader_FailsWithAClearError_ForAValueOutsideTheRangeOfDecimal()
    {
        await using var conn = await _connections.CreateOpenConnectionAsync(_options);
        var ex = await Should.ThrowAsync<Exception>(() => ReadAsync(conn, "SELECT 1E40 FROM DUAL", "GetValue"));
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue(ex.GetType() + " " + ex.Message);
        mapping.Code.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.NumericNotRepresentable);
    }

    private static async Task<decimal> ReadAsync(DbConnection conn, string sql, string accessor)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        if (accessor == "Scalar")
        {
            return Convert.ToDecimal(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
        }

        await using var reader = await cmd.ExecuteReaderAsync();
        (await reader.ReadAsync()).ShouldBeTrue();
        switch (accessor)
        {
            case "GetValues":
                var row = new object[reader.FieldCount];
                reader.GetValues(row);
                return Convert.ToDecimal(row[0], CultureInfo.InvariantCulture);
            case "GetFieldValue": return reader.GetFieldValue<decimal>(0);
            case "GetDecimal": return reader.GetDecimal(0);
            default: return Convert.ToDecimal(reader.GetValue(0), CultureInfo.InvariantCulture);
        }
    }

    private static async Task ExecAsync(DbConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }
}
