namespace TrinoSqlEngine;

using System;
using System.Security;

/// <summary>
/// Raised when an AST or compiler security guard rejects an unsafe SQL expression or construct
/// (for example a dynamic, oversized, or backtracking-prone regex pattern on Databricks).
/// </summary>
public sealed class SqlSecurityException : SecurityException
{
    public SqlSecurityException()
    {
    }

    public SqlSecurityException(string message)
        : base(message)
    {
    }

    public SqlSecurityException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
