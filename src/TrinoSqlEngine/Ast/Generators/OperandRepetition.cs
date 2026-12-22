using System;
using TrinoSqlEngine.Ast.Nodes;

namespace TrinoSqlEngine.Ast.Generators;

/// <summary>
/// Bounds, before any text is emitted, how often a dialect writes the same operand: <c>greatest</c>/<c>least</c> and the malformed-JSON guard of a
/// JSON call repeat their operands, and the repetition multiplies along nesting.
/// </summary>
internal static class OperandRepetition
{
    /// <summary>Largest accepted repetition factor of one operand.</summary>
    internal const int MaxFactor = 64;

    /// <summary>
    /// Matches on the last name part, ignoring quoting, so a quoted or schema-qualified spelling cannot reach the native function.
    /// </summary>
    internal static bool IsGreatestLeast(FunctionCallExpression fn, out bool greatest)
    {
        greatest = false;
        if (fn.Name.Parts.Count == 0)
        {
            return false;
        }

        string name = fn.Name.Parts[^1].Value;
        if (name.Equals("greatest", StringComparison.OrdinalIgnoreCase))
        {
            greatest = true;
            return true;
        }

        return name.Equals("least", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Emission factor of a subtree: how many times its most repeated operand is written. Saturates at <c>MaxFactor + 1</c>.
    /// </summary>
    internal static int Factor(SqlNode node, Func<int, int> greatestLeastMultiplicity, int jsonInputMultiplicity)
    {
        ExecutionStackGuard.Ensure();
        if (node is FunctionCallExpression call && IsGreatestLeast(call, out _))
        {
            int nested = 1;
            foreach (Expression argument in call.Arguments)
            {
                nested = Math.Max(nested, Factor(argument, greatestLeastMultiplicity, jsonInputMultiplicity));
            }

            return Saturate((long)greatestLeastMultiplicity(call.Arguments.Count) * nested);
        }

        Expression? repeatedInput = node switch
        {
            JsonValueExpression value when jsonInputMultiplicity > 1 => value.Input,
            JsonExistsExpression exists when jsonInputMultiplicity > 1 => exists.Input,
            _ => null,
        };

        int max = 1;
        foreach (SqlNode child in node.EnumerateChildren())
        {
            int factor = Factor(child, greatestLeastMultiplicity, jsonInputMultiplicity);
            if (ReferenceEquals(child, repeatedInput))
            {
                factor = Saturate((long)jsonInputMultiplicity * factor);
            }

            max = Math.Max(max, factor);
        }

        return repeatedInput is not null ? Math.Max(max, jsonInputMultiplicity) : max;
    }

    private static int Saturate(long total) => total > MaxFactor ? MaxFactor + 1 : (int)total;
}
