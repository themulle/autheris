using System;
using System.Data.Common;
using System.Globalization;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>PostgreSQL numeric results beyond the precision of <see cref="decimal"/> follow the same rule as Oracle NUMBER.</summary>
public sealed class PostgreSqlNumericPrecisionTests : IClassFixture<PostgreSqlContainerFixture>, IDisposable
{
    private readonly WebApplicationFactory<Program> _host;
    private readonly ISqlConnectionFactory _connections;
    private readonly DataSourceConnectionOptions _options;

    public PostgreSqlNumericPrecisionTests(PostgreSqlContainerFixture fixture)
    {
        _host = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
            builder.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
            builder.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("PostgreSqlNumericPrecisionTests"));
            builder.UseSetting("Gateway:DataSources:Connections:warehouse:Provider", "PostgreSql");
            builder.UseSetting("Gateway:DataSources:Allowlist:0", "warehouse");
            builder.UseSetting("Gateway:DataSources:Connections:warehouse:ConnectionString", fixture.ConnectionString);
            builder.UseSetting("Gateway:DataSources:Connections:warehouse:DefaultSchema", "public");
        });
        _connections = _host.Services.GetRequiredService<ISqlConnectionFactory>();
        _options = _host.Services.GetRequiredService<IOptions<GatewayOptions>>().Value.DataSources!.Connections!["warehouse"];
    }

    public void Dispose() => _host.Dispose();

    [Theory]
    [InlineData("SELECT 1::numeric/3", "GetValue")]
    [InlineData("SELECT AVG(v) FROM (VALUES (1),(1),(2)) t(v)", "GetValue")]
    [InlineData("SELECT STDDEV(v) FROM (VALUES (10.25),(20.25)) t(v)", "GetValues")]
    [InlineData("SELECT sqrt(2::numeric)", "GetFieldValue")]
    [InlineData("SELECT 1::numeric/3", "GetDecimal")]
    public async Task Numeric_WithinDecimal_IsReturnedOnEveryAccessor(string sql, string accessor)
    {
        await using var conn = await _connections.CreateOpenConnectionAsync(_options);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await using var reader = await cmd.ExecuteReaderAsync();
        (await reader.ReadAsync()).ShouldBeTrue();
        var value = accessor switch
        {
            "GetValues" => Values(reader),
            "GetFieldValue" => reader.GetFieldValue<decimal>(0),
            "GetDecimal" => reader.GetDecimal(0),
            _ => Convert.ToDecimal(reader.GetValue(0), CultureInfo.InvariantCulture)
        };
        value.ShouldBeGreaterThan(0m);
    }

    private static decimal Values(DbDataReader reader)
    {
        var row = new object[reader.FieldCount];
        reader.GetValues(row);
        return Convert.ToDecimal(row[0], CultureInfo.InvariantCulture);
    }

    [Theory]
    [InlineData("SELECT 1e40::numeric", "GetValue")]
    [InlineData("SELECT 123456789012345678.12345678901234567891::numeric(38,20)", "GetValue")]
    [InlineData("SELECT 123456789012345678.12345678901234567891::numeric(38,20)", "GetFieldValue")]
    [InlineData("SELECT 123456789012345678.12345678901234567891::numeric(38,20)", "GetValues")]
    [InlineData("SELECT 123456789012345678.12345678901234567891::numeric(38,20)", "GetDecimal")]
    public async Task Numeric_BeyondTheDigitsOfDecimal_FailsWithAClearErrorNotAWrongValue(string sql, string accessor)
    {
        await using var conn = await _connections.CreateOpenConnectionAsync(_options);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await using var reader = await cmd.ExecuteReaderAsync();
        (await reader.ReadAsync()).ShouldBeTrue();
        var ex = Should.Throw<Exception>(() => accessor switch
        {
            "GetValues" => Values(reader),
            "GetFieldValue" => reader.GetFieldValue<decimal>(0),
            "GetDecimal" => reader.GetDecimal(0),
            _ => Convert.ToDecimal(reader.GetValue(0), CultureInfo.InvariantCulture)
        });
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue(ex.GetType() + " " + ex.Message);
        mapping.Code.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.NumericNotRepresentable);
    }
}
