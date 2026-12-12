namespace TrinoSqlEngine.Parsing;

using Antlr4.Runtime;
using Antlr4.Runtime.Misc;

/// <summary>
/// Classifies a parser failure into a <see cref="SqlSyntaxHint"/> from the offending token, the token before it and the tokens the parser
/// expected. Only token types and the fixed parameter spelling are inspected; the result is an enum, never statement text.
/// </summary>
internal static class SqlSyntaxHintClassifier
{
    /// <summary>The identifier a client parameter becomes before parsing (<c>@n</c> → <c>__param_n</c>).</summary>
    private const string ClientParameterPlaceholderPrefix = "__param_";

    public static SqlSyntaxHint Classify(IToken? offending, ITokenStream? tokens, IntervalSet? expected, IVocabulary vocabulary)
    {
        if (offending is null)
        {
            return SqlSyntaxHint.None;
        }

        if (tokens is not null && IsParameter(offending) && IsRowCountPosition(tokens, offending.TokenIndex))
        {
            return SqlSyntaxHint.ParameterInRowCount;
        }

        if (expected is not null && expected.Contains(SqlBaseParser.IDENTIFIER) && IsKeyword(offending.Type, vocabulary))
        {
            return SqlSyntaxHint.KeywordAsIdentifier;
        }

        return SqlSyntaxHint.None;
    }

    private static bool IsParameter(IToken token) =>
        token.Text is { } text
        && (text == "@" || (token.Type == SqlBaseParser.IDENTIFIER && text.StartsWith(ClientParameterPlaceholderPrefix, System.StringComparison.OrdinalIgnoreCase)));

    /// <summary>True when the default-channel token before <paramref name="index"/> is <c>LIMIT</c>, <c>OFFSET</c> or <c>FETCH FIRST|NEXT</c>.</summary>
    private static bool IsRowCountPosition(ITokenStream tokens, int index)
    {
        int previous = PreviousDefault(tokens, index);
        if (previous < 0)
        {
            return false;
        }

        int type = tokens.Get(previous).Type;
        if (type is SqlBaseParser.LIMIT or SqlBaseParser.OFFSET)
        {
            return true;
        }

        if (type is SqlBaseParser.FIRST or SqlBaseParser.NEXT)
        {
            int before = PreviousDefault(tokens, previous);
            return before >= 0 && tokens.Get(before).Type == SqlBaseParser.FETCH;
        }

        return false;
    }

    private static int PreviousDefault(ITokenStream tokens, int index)
    {
        for (int i = index - 1; i >= 0; i--)
        {
            if (tokens.Get(i).Channel == TokenConstants.DefaultChannel)
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>A keyword token: its literal name is a quoted word (<c>'WHERE'</c>), unlike identifiers, literals and operators.</summary>
    private static bool IsKeyword(int type, IVocabulary vocabulary)
    {
        string? literal = vocabulary.GetLiteralName(type);
        if (literal is not { Length: > 2 } || literal[0] != '\'' || literal[^1] != '\'')
        {
            return false;
        }

        for (int i = 1; i < literal.Length - 1; i++)
        {
            if (!char.IsAsciiLetterUpper(literal[i]) && literal[i] != '_')
            {
                return false;
            }
        }

        return true;
    }
}
