namespace TrinoSqlEngine;

/// <summary>
/// The SQL Server engine major version a data source runs. The minimum supported version is 2017. The version only selects
/// syntax and never changes semantics: every version returns identical results for the same governed statement.
/// </summary>
public enum SqlServerVersion
{
    /// <summary>SQL Server 2017 and newer: the portable SQL (default).</summary>
    Sql2017 = 2017,

    /// <summary>SQL Server 2019: emits exactly the portable SQL, because no newer construct has identical semantics.</summary>
    Sql2019 = 2019,

    /// <summary>SQL Server 2022: native <c>IS [NOT] DISTINCT FROM</c>.</summary>
    Sql2022 = 2022
}
