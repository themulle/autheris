namespace TrinoSqlEngine.Ast.Builder;

using System.Collections.Generic;
using Antlr4.Runtime.Tree;

/// <summary>The terminal token texts of a parse subtree, in order (SQL-3: rebuilt from tokens, not from <c>GetText()</c>, which drops whitespace).</summary>
internal static class ParseTreeText
{
    public static void CollectTerminalTexts(IParseTree node, List<string> tokens)
    {
        if (node is ITerminalNode terminal)
        {
            tokens.Add(terminal.GetText());
            return;
        }

        for (var i = 0; i < node.ChildCount; i++)
        {
            CollectTerminalTexts(node.GetChild(i), tokens);
        }
    }
}
