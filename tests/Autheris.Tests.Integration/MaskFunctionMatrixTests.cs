using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Masking;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using DuckDB.NET.Data;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;
using Npgsql;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>Every mask function on a column of every type: the database accepts the generated expression, and no protected value comes back.</summary>
[Trait("Category", "Security")]
public sealed class MaskFunctionMatrixTests
{
    private static readonly TableIdentity Table = new("s", "facts");

    private static readonly IOptions<GatewayOptions> Options = Microsoft.Extensions.Options.Options.Create(new GatewayOptions());

    /// <summary>One column per type: the type in the catalog and a value that the row holds; the second row is NULL.</summary>
    private static readonly (string Name, string PostgreSql, string SqlServer, string DuckDb, string Value)[] Columns =
    [
        ("c_text", "text", "nvarchar(100)", "varchar", "'person@mail.example'"),
        ("c_char", "character varying(40)", "varchar(40)", "varchar", "'DE89370400440532013000'"),
        ("c_int", "integer", "int", "integer", "1234567"),
        ("c_big", "bigint", "bigint", "bigint", "1234567890123"),
        ("c_small", "smallint", "smallint", "smallint", "12345"),
        ("c_dec", "numeric(18,4)", "decimal(18,4)", "decimal(18,4)", "4711.1234"),
        ("c_float", "double precision", "float", "double", "47.115678"),
        ("c_real", "real", "real", "real", "47.25"),
        ("c_date", "date", "date", "date", "'1984-05-17'"),
        ("c_stamp", "timestamp", "datetime2", "timestamp", "'1984-05-17 13:14:15'"),
        ("c_zone", "timestamp with time zone", "datetimeoffset", "timestamp with time zone", "'1984-05-17 13:14:15+00:00'"),
        ("c_bool", "boolean", "bit", "boolean", "'true'"),
        ("c_uuid", "uuid", "uniqueidentifier", "uuid", "'6f9619ff-8b86-d011-b42d-00cf4fc964ff'"),
    ];

    private static readonly (MaskFunction Function, string Parameters, string? Key)[] Functions =
    [
        (MaskFunction.Nullify, "{}", null),
        (MaskFunction.Redact, "{}", null),
        (MaskFunction.TypeSafeRedact, "{}", null),
        (MaskFunction.Partial, "{\"keep_first\":1,\"keep_last\":2}", null),
        (MaskFunction.Hash, "{}", "mask-key"),
        (MaskFunction.Tokenize, "{}", "mask-key"),
        (MaskFunction.TruncateDate, "{\"unit\":\"year\"}", null),
        (MaskFunction.BucketNumber, "{\"width\":100}", null),
        (MaskFunction.RoundNumber, "{\"digits\":-2}", null),
        (MaskFunction.EmailDomain, "{}", null),
        (MaskFunction.GeoJitter, "{\"decimals\":1}", null),
    ];

    [Fact]
    public async Task PostgreSql_accepts_every_mask()
    {
        await using var database = await PostgreSqlTestDatabase.CreateAsync();
        await using var connection = new NpgsqlConnection(database.ConnectionString);
        await RunAsync(connection, TargetSqlDialect.PostgreSql, "CREATE EXTENSION IF NOT EXISTS pgcrypto; CREATE SCHEMA s;", c => c.PostgreSql);
    }

    [Fact]
    public async Task SqlServer_accepts_every_mask()
    {
        await using var database = await SqlServerTestDatabase.CreateAsync();
        await using var connection = new SqlConnection(database.ConnectionString);
        await RunAsync(connection, TargetSqlDialect.SqlServer, "EXEC('CREATE SCHEMA s');", c => c.SqlServer);
    }

    [Fact]
    public async Task DuckDb_accepts_every_mask()
    {
        await using var connection = new DuckDBConnection("Data Source=:memory:");
        await RunAsync(connection, TargetSqlDialect.DuckDb, "CREATE SCHEMA s;", c => c.DuckDb);
    }

    /// <summary>Without a database: the expression is complete in every dialect, also in those that no test server speaks.</summary>
    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.Databricks)]
    public void Generated_expressions_are_balanced(TargetSqlDialect dialect)
    {
        foreach (var (function, column, type, compiled) in Compiled(dialect, TypeOf(dialect)))
        {
            int depth = 0;
            foreach (var character in compiled.Sql)
            {
                depth += character == '(' ? 1 : character == ')' ? -1 : 0;
                depth.ShouldBeGreaterThanOrEqualTo(0, $"{function} on {column} {type}: {compiled.Sql}");
            }

            depth.ShouldBe(0, $"{function} on {column} {type}: {compiled.Sql}");
        }
    }

    private static Func<(string Name, string PostgreSql, string SqlServer, string DuckDb, string Value), string> TypeOf(TargetSqlDialect dialect) => dialect switch
    {
        TargetSqlDialect.SqlServer => c => c.SqlServer,
        TargetSqlDialect.DuckDb => c => c.DuckDb,
        TargetSqlDialect.PostgreSql => c => c.PostgreSql,
        TargetSqlDialect.Oracle => c => c.Name switch
        {
            "c_dec" => "number(18,4)",
            "c_int" or "c_big" or "c_small" or "c_bool" => "number",
            "c_float" => "binary_double",
            "c_real" => "binary_float",
            "c_date" => "date",
            "c_stamp" => "timestamp",
            "c_zone" => "timestamp(6) with time zone",
            _ => "varchar2(100)",
        },
        _ => c => c.Name switch
        {
            "c_dec" => "decimal(18,4)",
            "c_int" => "int",
            "c_big" => "bigint",
            "c_small" => "smallint",
            "c_bool" => "boolean",
            "c_float" => "double",
            "c_real" => "float",
            "c_date" => "date",
            "c_stamp" => "timestamp_ntz",
            "c_zone" => "timestamp",
            _ => "string",
        },
    };

    private static async Task RunAsync(DbConnection connection, TargetSqlDialect dialect, string prepare, Func<(string Name, string PostgreSql, string SqlServer, string DuckDb, string Value), string> type)
    {
        await connection.OpenAsync();
        await ExecuteAsync(connection, prepare);
        await ExecuteAsync(connection, $"CREATE TABLE s.facts ({string.Join(", ", Columns.Select(c => $"{c.Name} {type(c)} NULL"))})");
        await ExecuteAsync(connection, $"INSERT INTO s.facts VALUES ({string.Join(", ", Columns.Select(c => c.Value))})");
        await ExecuteAsync(connection, $"INSERT INTO s.facts VALUES ({string.Join(", ", Columns.Select(_ => "NULL"))})");

        var failures = new StringBuilder();
        foreach (var (function, column, columnType, compiled) in Compiled(dialect, type))
        {
            var clear = await ReadAsync(connection, command => command.CommandText = $"SELECT {column} FROM s.facts");
            try
            {
                var masked = await ReadAsync(connection, command => CompiledSqlBinders.For(dialect).Bind(command, compiled, new Dictionary<string, object?>()));
                masked.Count.ShouldBe(2);
                if (masked.Any(v => v is not null && v == clear.Single(c => c is not null)))
                {
                    failures.AppendLine($"{function} on {columnType}: the value is unchanged");
                }
            }
            catch (DbException ex)
            {
                failures.AppendLine($"{function} on {columnType}: {ex.Message} -- {compiled.Sql}");
            }
        }

        failures.ToString().ShouldBeEmpty();
    }

    private static IEnumerable<(MaskFunction Function, string Column, string Type, CompiledSql Compiled)> Compiled(
        TargetSqlDialect dialect, Func<(string Name, string PostgreSql, string SqlServer, string DuckDb, string Value), string> type)
    {
        var masks = new SqlDataMaskingProvider(Options, new Keys());
        var catalog = new InMemoryTableCatalog([new TableCatalogEntry(Table, [.. Columns.Select(c => new CatalogColumn(c.Name, type(c)))], 1)], "s");
        foreach (var column in Columns)
        {
            foreach (var (function, parameters, key) in Functions)
            {
                var resolution = masks.ResolveClassificationMask(function, parameters, column.Name, type(column), dialect, key);
                resolution.IsDenied.ShouldBeFalse($"{function}: {resolution.DenialReason}");
                var policy = new GovernancePolicy { RowFilters = new AllRows(), Masks = new OneMask(column.Name, resolution.Spec!), Catalog = catalog };
                var request = new CompileRequest { TargetDialect = dialect, TokenGuards = SqlTokenSecurityOptions.Strict, Policy = policy };
                yield return (function, column.Name, type(column), new FastSqlEngine().Compile($"SELECT {column.Name} FROM s.facts".AsMemory(), request, CancellationToken.None));
            }
        }
    }

    private static async Task ExecuteAsync(DbConnection connection, string sql)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }

    private static async Task<List<string?>> ReadAsync(DbConnection connection, Action<DbCommand> prepare)
    {
        await using var command = connection.CreateCommand();
        prepare(command);
        await using var reader = await command.ExecuteReaderAsync();
        var values = new List<string?>();
        while (await reader.ReadAsync())
        {
            values.Add(await reader.IsDBNullAsync(0) ? null : Convert.ToString(reader.GetValue(0), System.Globalization.CultureInfo.InvariantCulture));
        }

        return values;
    }

    private sealed class AllRows : IPolicyPredicateProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => false;

        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.DenyAll;
    }

    private sealed class OneMask(string masked, MaskSpec spec) : IColumnMaskProvider
    {
        public bool HasMask(TableIdentity table, string column) => string.Equals(column, masked, StringComparison.OrdinalIgnoreCase);

        public MaskSpec GetMask(TableIdentity table, string column) => spec;
    }

    private sealed class Keys : IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretRef) => Encoding.ASCII.GetBytes("mask-key-for-tests-0123456789abcdef");
    }
}
