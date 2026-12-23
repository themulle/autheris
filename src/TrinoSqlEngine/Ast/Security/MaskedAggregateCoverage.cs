namespace TrinoSqlEngine.Ast.Security;

using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// The part of the coverage proof that belongs to <see cref="MaskedAggregateMode.Null"/>. Like the verifier it works on the final tree and
/// does not trust the visitor.
/// </summary>
internal sealed class MaskedAggregateCoverage
{
    /// <summary>
    /// True when <paramref name="item"/> is a permitted typed NULL. It is permitted only when the compile asked for it, in a user block of a
    /// read (never in a policy or directly over a physical table), under an alias, and with a type of the closed list; anything else throws.
    /// Every other position of the node is an unknown expression to the verifier.
    /// </summary>
    public static bool IsPermittedNull(ColumnSelectItem item, bool enabled, bool policyScope, bool overPhysicalTable, TargetSqlDialect dialect)
    {
        if (item.Expression is not MaskedAggregateNullExpression node) return false;

        if (!enabled || policyScope || overPhysicalTable || string.IsNullOrEmpty(item.Alias?.Value))
        {
            throw new SecurityCoverageException("A masked aggregate placeholder is not permitted in this position.");
        }

        if (!MaskedAggregateType.TryParseCanonical(node.TypeName, dialect, out _))
        {
            throw new SecurityCoverageException("A masked aggregate placeholder does not carry a permitted type.");
        }

        return true;
    }
}
