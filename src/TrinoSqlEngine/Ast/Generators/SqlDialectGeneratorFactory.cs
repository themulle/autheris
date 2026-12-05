namespace TrinoSqlEngine.Ast.Generators;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using TrinoSqlEngine;

/// <summary>
/// Factory providing singleton instances of SQL dialect generators.
/// </summary>
public static class SqlDialectGeneratorFactory
{
    private static readonly FrozenDictionary<TargetSqlDialect, ISqlDialectGenerator> Generators =
        new Dictionary<TargetSqlDialect, ISqlDialectGenerator>
        {
            [TargetSqlDialect.Ansi] = new AnsiDialectGenerator(),
            [TargetSqlDialect.SqlServer] = new SqlServerDialectGenerator(),
            [TargetSqlDialect.PostgreSql] = new PostgreSqlDialectGenerator(),
            [TargetSqlDialect.DuckDb] = new DuckDbDialectGenerator(),
            [TargetSqlDialect.Oracle] = new OracleDialectGenerator(),
            [TargetSqlDialect.Databricks] = new DatabricksDialectGenerator()
        }.ToFrozenDictionary();

    private static readonly SqlServerDialectGenerator SqlServer2022Generator = new(SqlServerVersion.Sql2022);

    /// <summary>The portable generator of the dialect; for SQL Server this is the 2017 SQL that is valid on every version.</summary>
    public static ISqlDialectGenerator GetGenerator(TargetSqlDialect dialect)
    {
        if (Generators.TryGetValue(dialect, out var generator))
        {
            return generator;
        }

        // SQL-3: no silent fallback to ANSI for an unknown dialect (fail-closed).
        throw new ArgumentOutOfRangeException(nameof(dialect), dialect, "No SQL generator is registered for this dialect.");
    }

    /// <summary>The generator of the dialect for a SQL Server version; the version affects only <see cref="TargetSqlDialect.SqlServer"/>.</summary>
    public static ISqlDialectGenerator GetGenerator(TargetSqlDialect dialect, SqlServerVersion sqlServerVersion)
    {
        if (!Enum.IsDefined(sqlServerVersion))
        {
            throw new ArgumentOutOfRangeException(nameof(sqlServerVersion), "Unsupported SQL Server version.");
        }

        return dialect == TargetSqlDialect.SqlServer && sqlServerVersion == SqlServerVersion.Sql2022
            ? SqlServer2022Generator
            : GetGenerator(dialect);
    }
}
