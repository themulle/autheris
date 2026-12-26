namespace Autheris.Application.Sql;

using System;
using System.Security;

/// <summary>
/// SEC M-10: Security rejection raised by the governed WebSQL pipeline whose message is curated and safe
/// to return to the client (no database, schema, policy or server internals).
/// All other exceptions are mapped to generic client messages by the WebSQL endpoint.
/// </summary>
public class WebSqlPolicyException : SecurityException
{
    /// <summary>Code of the refusal for a token that does not carry the explicit write scope (or is marked read-only).</summary>
    public const string ReadOnlyTokenCode = "READ_ONLY_TOKEN";

    public string? Code { get; init; }

    /// <summary>
    /// Closed reason of a refused DML statement for the <c>WEBSQL_DML_REJECTED</c> audit record (a <see cref="DmlDenyCodes"/> constant).
    /// Audit only: the client response never carries it.
    /// </summary>
    public string? AuditDenyCode { get; init; }

    /// <summary>The policy decision's reason code behind <see cref="AuditDenyCode"/> (for example <c>no_write_grant</c>); audit only.</summary>
    public string? AuditPolicyReason { get; init; }

    public WebSqlPolicyException()
        : base("The SQL statement was rejected by the WebSQL security policy.")
    {
    }

    public WebSqlPolicyException(string message)
        : base(message)
    {
    }

    public WebSqlPolicyException(string message, string code)
        : base(message)
    {
        Code = code;
    }

    public WebSqlPolicyException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public WebSqlPolicyException(string message, string code, Exception innerException)
        : base(message, innerException)
    {
        Code = code;
    }
}

/// <summary>
/// a table is not usable for the caller (not registered, inactive, no columns, denied, case-spelling conflict). Every such
/// cause maps to the one stable code <c>SQL_POLICY_DENIED</c>, so a response never tells whether the table exists. Statement-level
/// rejections that do not depend on the table stay plain <see cref="WebSqlPolicyException"/> (<c>SQL_POLICY_VIOLATION</c>).
/// </summary>
public sealed class WebSqlTableDeniedException : WebSqlPolicyException
{
    public WebSqlTableDeniedException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// A statement that names no table (for example <c>SELECT 1</c> or a function probe without <c>FROM</c>). Decided from the parse alone, so the
/// answer is the same for every caller and catalog state: <c>SQL_POLICY_VIOLATION</c> with the fixed <see cref="Hint"/>.
/// </summary>
public sealed class WebSqlTablelessStatementException : WebSqlPolicyException
{
    /// <summary>The fixed way out: no function can be probed without a table, and the permitted functions of a source are listed.</summary>
    public const string Hint =
        "A statement without a table is not permitted, so a function cannot be probed on its own and the refusal says nothing about any data source. " +
        "Name a table of the source (for example SELECT <expression> FROM <source>.<schema>.<table> LIMIT 1) or list the permitted functions with SHOW FUNCTIONS FROM <source>.";

    public WebSqlTablelessStatementException()
        : base("WebSQL statements must reference at least one governed catalog table. Table-less statements (e.g. standalone function calls) are not permitted.")
    {
    }
}

/// <summary>
/// A statement is refused for its shape alone, with a fixed way out. The answer is 422 with <see cref="WebSqlPolicyException.Code"/> and
/// <see cref="Hint"/>, so the hint is a constant text and never repeats a part of the statement.
/// </summary>
public sealed class WebSqlStatementShapeException : WebSqlPolicyException
{
    public WebSqlStatementShapeException(string code, string hint)
        : base(hint, code)
    {
        Hint = hint;
    }

    public string Hint { get; }
}
