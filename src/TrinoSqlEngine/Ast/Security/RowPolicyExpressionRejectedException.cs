namespace TrinoSqlEngine.Ast.Security;

using System.Security;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// Raised when the row-policy expression guard refuses an expression or type coercion on a policy-protected table
/// (<see cref="GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed"/>).
/// Preserves the fixed, data-free <see cref="RowPolicyErrorGuard.Message"/> while exposing a stable machine-readable code,
/// the target dialect and whether the statement sat behind an evaluation fence, so the gateway can answer a dialect-correct hint.
/// </summary>
public sealed class RowPolicyExpressionRejectedException : SecurityException
{
    /// <summary>
    /// The dialect-neutral remediation hint: true on every dialect, with or without an evaluation fence. The gateway answers a
    /// dialect-specific hint derived from <see cref="Dialect"/> and <see cref="EvaluationFenced"/> instead.
    /// </summary>
    public const string SafeHint =
        "On a table with a row policy, write expressions that cannot fail on a row you cannot see: compare a column only with a value of its own type and divide only by a constant other than zero.";

    public RowPolicyExpressionRejectedException()
        : base(RowPolicyErrorGuard.Message)
    {
    }

    /// <summary>A refusal raised while compiling for <paramref name="dialect"/>; <paramref name="evaluationFenced"/> tells whether the guard ran in fenced mode.</summary>
    public RowPolicyExpressionRejectedException(TargetSqlDialect dialect, bool evaluationFenced)
        : base(RowPolicyErrorGuard.Message)
    {
        Dialect = dialect;
        EvaluationFenced = evaluationFenced;
    }

    public string Code => GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed;

    /// <summary>The dialect-neutral hint (<see cref="SafeHint"/>).</summary>
    public string Hint => SafeHint;

    /// <summary>The target dialect of the refused compilation; null when the refusal was raised outside a compilation.</summary>
    public TargetSqlDialect? Dialect { get; }

    /// <summary>True when every policy-protected table of the read statement sat behind a proven evaluation fence.</summary>
    public bool EvaluationFenced { get; }
}
