namespace TrinoSqlEngine.Ast.Emit;

using System;

/// <summary>The one rule for binding a value with an offset: Npgsql writes <c>timestamptz</c> only with offset zero, every other provider keeps the offset.</summary>
public static class ProviderInstant
{
    /// <summary>The value to bind: for PostgreSQL an instant in UTC, otherwise and for every other type <paramref name="value"/> unchanged.</summary>
    public static object? ForBinding(object? value, TargetSqlDialect dialect) =>
        dialect == TargetSqlDialect.PostgreSql && value is DateTimeOffset instant ? instant.ToUniversalTime() : value;
}
