using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Tests.Integration.Governance;
using Autheris.Tests.Common.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>PostgreSQL numeric results beyond the precision of <see cref="decimal"/> follow the same rule as Oracle NUMBER.</summary>
public sealed class PostgreSqlNumericPrecisionTests : IClassFixture<PostgreSqlNumericPrecisionTests.HostFixture>
{
    private readonly ISqlConnectionFactory _connections;
    private readonly DataSourceConnectionOptions _options;

    public PostgreSqlNumericPrecisionTests(HostFixture host)
    {
        _connections = host.Services.GetRequiredService<ISqlConnectionFactory>();
        _options = host.Services.GetRequiredService<IOptions<GatewayOptions>>().Value.DataSources!.Connections!["warehouse"];
    }

    /// <summary>One gateway host with a PostgreSQL data source for every test of the class.</summary>
    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        private PostgreSqlTestDatabase? _db;

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            _db = PostgreSqlTestDatabase.CreateAsync().GetAwaiter().GetResult();
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("PostgreSqlNumericPrecisionTests"),
                ["Gateway:DataSources:Connections:warehouse:Provider"] = "PostgreSql",
                ["Gateway:DataSources:Allowlist:0"] = "warehouse",
                ["Gateway:DataSources:Connections:warehouse:ConnectionString"] = _db.ConnectionString,
                ["Gateway:DataSources:Connections:warehouse:DefaultSchema"] = "public",
            });
        }

        public override async ValueTask DisposeAsync()
        {
            await base.DisposeAsync();
            if (_db is not null)
            {
                await _db.DisposeAsync();
            }
        }
    }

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
