namespace Autheris.Infrastructure.Persistence.Migrations;

/// <summary>
/// Database requirements of the SQL Server governance store. The schema defines its case semantics against a case-insensitive,
/// accent-sensitive database collation (<c>_CI_AS</c>): the lower-cased natural keys of the catalog and every identifier comparison
/// behave like PostgreSQL only there. Runtime statements name objects without schema, so the login's default schema must be <c>dbo</c>.
/// </summary>
internal static class SqlServerDatabaseRequirements
{
    internal const string CollationSql = "SELECT CONVERT(nvarchar(128), DATABASEPROPERTYEX(DB_NAME(), 'Collation'))";
    internal const string DefaultSchemaSql = "SELECT SCHEMA_NAME()";

    /// <summary>True for a case-insensitive, accent-sensitive collation name (for example <c>SQL_Latin1_General_CP1_CI_AS</c>).</summary>
    internal static bool IsSupportedCollation(string? collation) =>
        !string.IsNullOrWhiteSpace(collation)
        && collation.Contains("_CI_", StringComparison.OrdinalIgnoreCase)
        && (collation.Contains("_AS_", StringComparison.OrdinalIgnoreCase) || collation.EndsWith("_AS", StringComparison.OrdinalIgnoreCase));

    /// <summary>The violated requirement, or null when the database and login meet both.</summary>
    internal static GovernanceSchemaDriftException? Check(string? collation, string? defaultSchema)
    {
        if (!IsSupportedCollation(collation))
        {
            return new GovernanceSchemaDriftException(
                GovernanceMigrationCodes.UnsupportedCollation,
                $"The SQL Server database collation '{collation}' is not supported: the governance store requires a case-insensitive, accent-sensitive collation (_CI_AS) (fail closed).");
        }

        if (!string.Equals(defaultSchema, "dbo", StringComparison.OrdinalIgnoreCase))
        {
            return new GovernanceSchemaDriftException(
                GovernanceMigrationCodes.UnsupportedDefaultSchema,
                $"The default schema of the governance login is '{defaultSchema}'; the governance store requires 'dbo' (fail closed).");
        }

        return null;
    }
}
