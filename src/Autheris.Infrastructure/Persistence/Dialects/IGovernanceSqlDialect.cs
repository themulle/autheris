namespace Autheris.Infrastructure.Persistence.Dialects;

using System;
using System.Data.Common;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;

/// <summary>
/// Engine-specific SQL fragment and connection provider for the governance stores. Engine-specific SQL belongs here, not in
/// <c>is PostgreSqlGovernanceDialect</c> branches of the stores (#1856 ratchet).
/// </summary>
public interface IGovernanceSqlDialect
{
    string UpsertAccumulate(GovernanceTable table, ReadOnlySpan<string> keyColumns, ReadOnlySpan<string> setOnInsertColumns, ReadOnlySpan<string> counterColumns);
    string InsertReturning(string column);
    /// <summary>
    /// A single-row upsert keyed on the <see cref="GovernanceUpsertRole.Key"/> columns, with every value bound to the named parameters:
    /// PostgreSQL <c>INSERT ... ON CONFLICT (keys) DO UPDATE SET col = EXCLUDED.col</c> (<c>DO NOTHING</c> without update columns),
    /// SQL Server <c>MERGE dbo.TABLE WITH (HOLDLOCK)</c> on the key parameters. Insert-only columns keep their stored value on a match.
    /// </summary>
    string UpsertBound(GovernanceTable table, ReadOnlySpan<GovernanceUpsertColumn> columns);
    string LockRowsForUpdate { get; }
    string UtcNow { get; }
    string JsonValue(string column, string path);
    string StringAggregate(string expr, string separator);
    string LimitWithoutOrder(int n);
    /// <summary>
    /// Selects the SQL text for this engine. Prefer structured statement builders such as <see cref="UpsertBound"/>
    /// for new queries; use this method when existing engine-specific SQL statements differ structurally.
    /// </summary>
    string SelectSql(string postgreSql, string sqlServer);
    /// <summary>
    /// Selects the engine-specific value for this dialect (such as a transaction requirement or boolean flag).
    /// </summary>
    T Select<T>(T postgreSql, T sqlServer);
    bool IsUniqueViolation(DbException ex);
    bool IsTransient(DbException ex);
    IParameterBudgetProvider ParameterBudget { get; }
    DbConnection CreateConnection();
}

/// <summary>Strict validation of dialect SQL-fragment inputs.</summary>
internal static class GovernanceSqlInput
{
    private static readonly string[] Separators = [",", ", ", ";", "|", " "];

    public static string Identifier(string value, string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value, name);
        return SqlIdentifierGuard.ValidateQualifiedIdentifier(
            value,
            name,
            minSegments: 1,
            maxSegments: null,
            maxSegmentLength: null,
            allowLeadingDigit: true,
            message: "Unsafe SQL identifier or path.");
    }

    public static string Separator(string? separator)
    {
        separator ??= ",";
        return Array.IndexOf(Separators, separator) >= 0 ? separator : throw new ArgumentException("Separator not allowed.", nameof(separator));
    }
}

/// <summary>Internal bridge from <see cref="IGovernanceSqlDialect"/> to the internal <see cref="SqlDialect"/> codec enum.</summary>
internal static class GovernanceSqlDialectExtensions
{
    public static SqlDialect ToSqlDialect(this IGovernanceSqlDialect dialect)
    {
        ArgumentNullException.ThrowIfNull(dialect);
        return dialect.Select(SqlDialect.PostgreSql, SqlDialect.SqlServer);
    }
}
