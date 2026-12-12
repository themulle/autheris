namespace TrinoSqlEngine;

using System;
using Antlr4.Runtime.Misc;

/// <summary>Why the lexer or parser refused a statement; <see cref="Syntax"/> is the default.</summary>
public enum SqlSyntaxRejection
{
    Syntax = 0,
    Comment = 1,
    NestedComment = 2
}

/// <summary>A fixed way out a syntax error may carry; classified from token types only, never from statement text.</summary>
public enum SqlSyntaxHint
{
    None = 0,

    /// <summary>A parameter stands where <c>LIMIT</c>, <c>OFFSET</c> or <c>FETCH FIRST|NEXT</c> takes an integer literal.</summary>
    ParameterInRowCount = 1,

    /// <summary>A reserved keyword stands where the parser expected an identifier (an unquoted name that is a keyword).</summary>
    KeywordAsIdentifier = 2
}

/// <summary>
/// Thrown when SQL syntax analysis fails with a known source position (1-based line and column).
/// </summary>
public sealed class SqlSyntaxErrorException : ParseCanceledException
{
    public int Line { get; }
    public int Column { get; }

    /// <summary>The kind of refusal; a comment refusal never carries the comment text.</summary>
    public SqlSyntaxRejection Rejection { get; init; }

    /// <summary>The fixed way out of this syntax error, or <see cref="SqlSyntaxHint.None"/>.</summary>
    public SqlSyntaxHint Hint { get; init; }

    public SqlSyntaxErrorException(int line, int column, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Line = line;
        Column = column;
    }
}
