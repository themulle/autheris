namespace TrinoSqlEngine.Ast.Security;

using System.Security;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// A function of a client statement is not permitted. Carries the function name as written in the client text and its 1-based position;
/// the exception message is sanitized through <see cref="PublicSqlName"/> so untrusted names cannot inject control characters into logs.
/// </summary>
public sealed class FunctionNotPermittedException : SecurityException
{
    public string FunctionName { get; }

    public int? Line { get; private set; }

    public int? Column { get; private set; }

    public FunctionNotPermittedException(string functionName, int? line, int? column)
        : base(PublicSqlName.TryCreate(functionName, out var safeName)
            ? $"Function '{safeName}' is not permitted."
            : "Function is not permitted.")
    {
        FunctionName = functionName;
        Line = line;
        Column = column;
    }

    /// <summary>Forgets the position (it was computed against text the client did not write).</summary>
    public void DropPosition()
    {
        Line = null;
        Column = null;
    }
}
