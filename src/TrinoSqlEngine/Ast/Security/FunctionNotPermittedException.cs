namespace TrinoSqlEngine.Ast.Security;

using System.Security;

/// <summary>
/// A function of a client statement is not permitted. Carries the function name as written in the client text and its 1-based position;
/// the exception message is sanitized through <see cref="PublicSqlName"/> so untrusted names cannot inject control characters into logs.
/// </summary>
public sealed class FunctionNotPermittedException : SecurityException
{
    public const string FederatedReason = "federated";

    public const int MaxFunctionNameLength = 64;

    /// <summary>Normalized (lower-case, at most 64 characters, charset [a-z0-9_.]); empty when the written name cannot be echoed safely.</summary>
    public string FunctionName { get; }

    /// <summary>Fixed enum-like cause, currently only <see cref="FederatedReason"/>; null otherwise.</summary>
    public string? Reason { get; }

    /// <summary>
    /// The closest permitted form on the statement's data source (<see cref="Functions.SqlFunctionAlternatives"/>): fixed text from a closed
    /// table, never client input; null when there is none or the refusal is not tied to one dialect.
    /// </summary>
    public string? Alternative { get; init; }

    public int? Line { get; private set; }

    public int? Column { get; private set; }

    public FunctionNotPermittedException(string functionName, int? line, int? column)
        : this(functionName, line, column, null)
    {
    }

    public FunctionNotPermittedException(string functionName, int? line, int? column, string? reason)
        : base(Normalize(functionName) is { Length: > 0 } safeName
            ? $"Function '{safeName}' is not permitted."
            : "Function is not permitted.")
    {
        FunctionName = Normalize(functionName);
        Reason = reason;
        Line = line;
        Column = column;
    }

    private static string Normalize(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return string.Empty;
        }

        var lower = raw.ToLowerInvariant();
        foreach (var c in lower)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.'))
            {
                return string.Empty;
            }
        }

        return lower.Length > MaxFunctionNameLength ? lower[..MaxFunctionNameLength] : lower;
    }

    /// <summary>Forgets the position (it was computed against text the client did not write).</summary>
    public void DropPosition()
    {
        Line = null;
        Column = null;
    }
}
