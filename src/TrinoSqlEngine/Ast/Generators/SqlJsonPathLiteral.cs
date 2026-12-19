namespace TrinoSqlEngine.Ast.Generators;

using System.Security;

/// <summary>
/// #1966: the string literal of a governed JSON path. The text is re-rendered from the validated steps of the canonical path
/// (<see cref="SqlJsonPath.Parse"/>), never taken from client text, and every character is checked once more: only <c>$ . " [ ]</c>, digits,
/// letters, space, underscore and hyphen can appear, which are inert inside every dialect's string literal. Generators append the result as a
/// registered constant fragment. <paramref name="prefix"/> and <paramref name="suffix"/> are generator constants.
/// </summary>
internal static class SqlJsonPathLiteral
{
    public static string Render(string canonicalPath, string prefix = "", string suffix = "", bool nationalLiteral = false)
    {
        string rendered = SqlJsonPath.Canonical(SqlJsonPath.Parse(canonicalPath));
        foreach (char c in rendered)
        {
            if (!(c is '$' or '.' or '"' or '[' or ']' || SqlJsonPath.IsQuotedNameChar(c)))
            {
                throw new SecurityException("The JSON path contains a character outside the emitted subset.");
            }
        }

        return (nationalLiteral ? "N'" : "'") + prefix + rendered + suffix + "'";
    }
}
