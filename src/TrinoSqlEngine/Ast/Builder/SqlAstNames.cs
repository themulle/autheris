namespace TrinoSqlEngine.Ast.Builder;

using System;
using Antlr4.Runtime;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>Identifier, qualified-name and single-token text reads of the AST builder.</summary>
internal static class SqlAstNames
{
    /// <summary>
    /// The text of a rule that is a single token (every <c>identifier</c> alternative): the token text itself, without the
    /// <c>StringBuilder</c> walk of <c>RuleContext.GetText()</c>. Anything else falls back to <c>GetText()</c>.
    /// </summary>
    internal static string SingleTokenText(ParserRuleContext context) =>
        context.Start is { } start && ReferenceEquals(start, context.Stop) ? start.Text : context.GetText();

    internal static SqlIdentifier ToSqlIdentifier(SqlBaseParser.IdentifierContext context)
    {
        string text = SingleTokenText(context);
        bool isQuoted = IsQuotedIdentifier(text);
        string normalized = UnquoteIdentifier(text, isQuoted);
        return new SqlIdentifier(normalized, isQuoted);
    }

    internal static SqlQualifiedName ToSqlQualifiedName(SqlBaseParser.QualifiedNameContext context)
    {
        // The identifier children are read straight from the parse tree: the generated identifier() accessor copies them into a list
        // and an array first.
        var children = context.children;
        int count = 0;
        if (children != null)
        {
            for (int i = 0; i < children.Count; i++)
            {
                if (children[i] is SqlBaseParser.IdentifierContext) count++;
            }
        }

        if (count == 0)
        {
            string t = context.GetText();
            bool isQ = IsQuotedIdentifier(t);
            return new SqlQualifiedName(new[] { new SqlIdentifier(UnquoteIdentifier(t, isQ), isQ) });
        }

        var parts = new SqlIdentifier[count];
        int next = 0;
        for (int i = 0; i < children!.Count; i++)
        {
            if (children[i] is SqlBaseParser.IdentifierContext identifier)
            {
                parts[next++] = ToSqlIdentifier(identifier);
            }
        }

        return new SqlQualifiedName(parts);
    }

    internal static string UnquoteIdentifier(string text, bool isQuoted)
    {
        if (string.IsNullOrWhiteSpace(text)) return string.Empty;
        text = text.Trim();
        if (isQuoted && text.Length >= 2)
        {
            char first = text[0];
            char last = text[^1];
            if (first == '"' && last == '"') return text[1..^1].Replace("\"\"", "\"", StringComparison.Ordinal);
            if (first == '`' && last == '`') return text[1..^1].Replace("``", "`", StringComparison.Ordinal);
            if (first == '[' && last == ']') return text[1..^1].Replace("]]", "]", StringComparison.Ordinal);
        }
        return text;
    }

    internal static bool IsQuotedIdentifier(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        text = text.Trim();
        if (text.Length >= 2)
        {
            return (text[0] == '"' && text[^1] == '"') ||
                   (text[0] == '`' && text[^1] == '`') ||
                   (text[0] == '[' && text[^1] == ']');
        }
        return false;
    }
}
