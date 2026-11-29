namespace TrinoSqlEngine.Ast.Security;

using System.Security;

/// <summary>
/// Raised when the whole-row guard rejects a bare table/alias or qualified-wildcard whole-row reference
/// to a table that contains masked or denied columns.
/// </summary>
public sealed class WholeRowReferenceException : SecurityException
{
    public WholeRowReferenceException(string message)
        : base(message)
    {
    }
}
