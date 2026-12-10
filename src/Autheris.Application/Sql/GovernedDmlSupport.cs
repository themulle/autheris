namespace Autheris.Application.Sql;

using TrinoSqlEngine;

/// <summary>
/// The data source dialects on which governed DML is admitted. Governed DML needs a transaction: the affected-row cap
/// (<c>WebSql:MaxAffectedRows</c>), the INSERT check option, the write budget and the pre-commit outcome audit roll back a statement
/// that breaks them. Databricks (Delta) has no transaction, so no DML is admitted on it (WebSQL, REST row routes, GraphQL row
/// mutations). An allowlist: a dialect that is not named here is refused.
/// </summary>
public static class GovernedDmlSupport
{
    /// <summary>True when <paramref name="dialect"/> runs a governed DML statement inside a transaction that can be rolled back.</summary>
    public static bool IsTransactional(TargetSqlDialect dialect) =>
        dialect is TargetSqlDialect.SqlServer or TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle or TargetSqlDialect.DuckDb;
}
