namespace TrinoSqlEngine.Ast.Security;

using System;
using System.Collections.Generic;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Validates <c>regexp_replace</c> calls targeting Databricks (<c>java.util.regex</c>, backtracking engine).
/// Requires a bounded string literal pattern free of nested quantifiers, quantified ambiguous alternations,
/// lookarounds, and backreferences so queries cannot trigger catastrophic backtracking (ReDoS).
/// </summary>
internal static class DatabricksRegexPatternValidator
{
    internal const int MaxPatternLength = 256;
    internal const int MaxBoundedRepeat = 256;

    private enum LastAtomKind
    {
        None,
        ZeroWidth,
        Consuming,
        Group,
        Quantified
    }

    private enum EscapeAtomKind
    {
        ZeroWidth,
        Consuming
    }

    private enum SpecialGroupKind
    {
        Group,
        InlineFlagsOnly
    }

    private sealed class GroupFrame
    {
        public bool CaseInsensitive { get; set; }
        public bool HasQuantifier { get; set; }
        public bool HasAlternation { get; set; }
        public bool HasEmptyBranch { get; set; }
        public bool HasOverlappingBranches { get; set; }
        public bool BranchCanMatchEmpty { get; set; } = true;
        public bool BranchHasFirstAtom { get; set; }
        public char? BranchFirstLiteralChar { get; set; }
        public bool BranchFirstCaseInsensitive { get; set; }
        public bool HasNonLiteralFirstBranch { get; set; }
        public HashSet<char>? LiteralFirstChars { get; set; }
    }

    public static void ValidateIfRegexpReplace(FunctionCallExpression call)
    {
        ArgumentNullException.ThrowIfNull(call);

        if (!call.Name.SimpleName.Equals("regexp_replace", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (call.IsStar || call.Arguments.Count < 2)
        {
            throw new SqlSecurityException("Databricks regexp_replace requires a string literal pattern.");
        }

        Expression patternArg = StripParentheses(call.Arguments[1]);
        if (patternArg is not LiteralExpression { Type: LiteralType.String, Value: string pattern })
        {
            throw new SqlSecurityException("Databricks regexp_replace requires a string literal pattern.");
        }

        ValidatePattern(pattern);
    }

    internal static void ValidatePattern(string pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);

        if (pattern.Length > MaxPatternLength)
        {
            throw new SqlSecurityException($"Databricks regexp_replace pattern exceeds the maximum length of {MaxPatternLength} characters.");
        }

        if (pattern.Contains('\0', StringComparison.Ordinal))
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains a disallowed null character.");
        }

        var stack = new Stack<GroupFrame>();
        stack.Push(new GroupFrame());

        var lastAtom = LastAtomKind.None;
        GroupFrame? lastGroup = null;
        bool prevBranchCanMatchEmpty = true;

        int i = 0;
        while (i < pattern.Length)
        {
            char c = pattern[i];
            switch (c)
            {
                case '\\':
                {
                    var kind = ConsumeEscape(pattern, ref i, out char? escapedLiteralChar);
                    if (kind == EscapeAtomKind.ZeroWidth)
                    {
                        lastAtom = LastAtomKind.ZeroWidth;
                        lastGroup = null;
                    }
                    else
                    {
                        var frame = stack.Peek();
                        prevBranchCanMatchEmpty = frame.BranchCanMatchEmpty;
                        RecordConsumingAtom(frame, canMatchEmpty: false, escapedLiteralChar, frame.CaseInsensitive);
                        lastAtom = LastAtomKind.Consuming;
                        lastGroup = null;
                    }
                    break;
                }

                case '[':
                {
                    ConsumeCharacterClass(pattern, ref i);
                    var frame = stack.Peek();
                    prevBranchCanMatchEmpty = frame.BranchCanMatchEmpty;
                    RecordConsumingAtom(frame, canMatchEmpty: false, firstLiteralChar: null, firstCaseInsensitive: false);
                    lastAtom = LastAtomKind.Consuming;
                    lastGroup = null;
                    break;
                }

                case '(':
                {
                    if (i + 1 < pattern.Length && pattern[i + 1] == '?')
                    {
                        var special = ConsumeSpecialGroupPrefix(pattern, ref i, stack);
                        if (special == SpecialGroupKind.InlineFlagsOnly)
                        {
                            lastAtom = LastAtomKind.ZeroWidth;
                            lastGroup = null;
                        }
                        else
                        {
                            lastAtom = LastAtomKind.None;
                            lastGroup = null;
                        }
                    }
                    else
                    {
                        i++;
                        stack.Push(new GroupFrame { CaseInsensitive = stack.Peek().CaseInsensitive });
                        lastAtom = LastAtomKind.None;
                        lastGroup = null;
                    }
                    break;
                }

                case ')':
                {
                    if (stack.Count <= 1)
                    {
                        throw new SqlSecurityException("Databricks regexp_replace pattern contains an unmatched closing parenthesis.");
                    }

                    i++;
                    var closed = stack.Pop();
                    FinalizeBranch(closed, startNextBranch: false);

                    var parent = stack.Peek();
                    if (closed.HasQuantifier) parent.HasQuantifier = true;
                    if (closed.HasOverlappingBranches) parent.HasOverlappingBranches = true;
                    if (closed.HasEmptyBranch) parent.HasEmptyBranch = true;

                    prevBranchCanMatchEmpty = parent.BranchCanMatchEmpty;
                    char? propagatedFirstChar = !closed.HasEmptyBranch && !closed.HasAlternation
                        ? closed.BranchFirstLiteralChar
                        : null;
                    RecordConsumingAtom(
                        parent,
                        canMatchEmpty: closed.HasEmptyBranch,
                        propagatedFirstChar,
                        closed.BranchFirstCaseInsensitive);
                    lastAtom = LastAtomKind.Group;
                    lastGroup = closed;
                    break;
                }

                case '|':
                {
                    i++;
                    FinalizeBranch(stack.Peek(), startNextBranch: true);
                    lastAtom = LastAtomKind.None;
                    lastGroup = null;
                    break;
                }

                case '*':
                case '+':
                case '?':
                case '{':
                {
                    if (lastAtom is not (LastAtomKind.Consuming or LastAtomKind.Group))
                    {
                        throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid or chained quantifier.");
                    }

                    var (min, max) = ConsumeQuantifier(pattern, ref i);
                    var frame = stack.Peek();
                    frame.HasQuantifier = true;
                    if (min == 0)
                    {
                        frame.BranchCanMatchEmpty = prevBranchCanMatchEmpty;
                    }

                    if (lastAtom == LastAtomKind.Group && lastGroup is not null && (max is null || max > 1))
                    {
                        EnsureSafeRepeatedGroup(lastGroup);
                    }

                    lastAtom = LastAtomKind.Quantified;
                    lastGroup = null;
                    break;
                }

                case '^':
                case '$':
                {
                    i++;
                    lastAtom = LastAtomKind.ZeroWidth;
                    lastGroup = null;
                    break;
                }

                case '.':
                {
                    i++;
                    var frame = stack.Peek();
                    prevBranchCanMatchEmpty = frame.BranchCanMatchEmpty;
                    RecordConsumingAtom(frame, canMatchEmpty: false, firstLiteralChar: null, firstCaseInsensitive: false);
                    lastAtom = LastAtomKind.Consuming;
                    lastGroup = null;
                    break;
                }

                default:
                {
                    i++;
                    var frame = stack.Peek();
                    prevBranchCanMatchEmpty = frame.BranchCanMatchEmpty;
                    RecordConsumingAtom(frame, canMatchEmpty: false, c, frame.CaseInsensitive);
                    lastAtom = LastAtomKind.Consuming;
                    lastGroup = null;
                    break;
                }
            }
        }

        if (stack.Count != 1)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed group.");
        }
    }

    private static Expression StripParentheses(Expression expression)
    {
        while (expression is ParenthesizedExpression parenthesized)
        {
            expression = parenthesized.Expression;
        }

        return expression;
    }

    private static void EnsureSafeRepeatedGroup(GroupFrame group)
    {
        if (group.HasQuantifier)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern must not contain nested quantifiers.");
        }

        if (group.HasEmptyBranch)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern must not quantify a nullable group.");
        }

        if (group.HasOverlappingBranches)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern must not quantify an ambiguous alternation.");
        }
    }

    private static void RecordConsumingAtom(
        GroupFrame frame,
        bool canMatchEmpty,
        char? firstLiteralChar,
        bool firstCaseInsensitive)
    {
        if (!canMatchEmpty)
        {
            frame.BranchCanMatchEmpty = false;
        }

        if (!frame.BranchHasFirstAtom)
        {
            frame.BranchHasFirstAtom = true;
            frame.BranchFirstLiteralChar = firstLiteralChar;
            frame.BranchFirstCaseInsensitive = firstCaseInsensitive;
        }
    }

    private static void FinalizeBranch(GroupFrame frame, bool startNextBranch)
    {
        if (frame.BranchCanMatchEmpty)
        {
            frame.HasEmptyBranch = true;
        }

        if (startNextBranch || frame.HasAlternation)
        {
            if (!frame.BranchCanMatchEmpty)
            {
                if (frame.BranchFirstLiteralChar is char firstChar)
                {
                    frame.LiteralFirstChars ??= new HashSet<char>();
                    if (frame.HasNonLiteralFirstBranch)
                    {
                        frame.HasOverlappingBranches = true;
                    }
                    else if (frame.BranchFirstCaseInsensitive)
                    {
                        char lower = char.ToLowerInvariant(firstChar);
                        char upper = char.ToUpperInvariant(firstChar);
                        bool addedLower = frame.LiteralFirstChars.Add(lower);
                        bool addedUpper = lower == upper || frame.LiteralFirstChars.Add(upper);
                        if (!addedLower || !addedUpper)
                        {
                            frame.HasOverlappingBranches = true;
                        }
                    }
                    else if (!frame.LiteralFirstChars.Add(firstChar))
                    {
                        frame.HasOverlappingBranches = true;
                    }
                }
                else
                {
                    if (frame.HasNonLiteralFirstBranch || (frame.LiteralFirstChars is { Count: > 0 }))
                    {
                        frame.HasOverlappingBranches = true;
                    }

                    frame.HasNonLiteralFirstBranch = true;
                }
            }
        }

        if (startNextBranch)
        {
            frame.HasAlternation = true;
            frame.BranchCanMatchEmpty = true;
            frame.BranchHasFirstAtom = false;
            frame.BranchFirstLiteralChar = null;
            frame.BranchFirstCaseInsensitive = false;
        }
    }

    private static EscapeAtomKind ConsumeEscape(string pattern, ref int index, out char? literalChar)
    {
        index++; // consume '\\'
        if (index >= pattern.Length)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains a trailing backslash escape.");
        }

        char esc = pattern[index++];
        if (esc is >= '1' and <= '9' or 'k')
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern must not contain backreferences.");
        }

        if (esc == 'Q')
        {
            int endQuote = pattern.IndexOf(@"\E", index, StringComparison.Ordinal);
            int contentEnd = endQuote >= 0 ? endQuote : pattern.Length;
            int contentLength = contentEnd - index;
            char? first = contentLength > 0 ? pattern[index] : null;
            index = endQuote >= 0 ? endQuote + 2 : pattern.Length;
            literalChar = first;
            return contentLength > 0 ? EscapeAtomKind.Consuming : EscapeAtomKind.ZeroWidth;
        }

        switch (esc)
        {
            case 'b':
            case 'B':
            case 'A':
            case 'Z':
            case 'z':
            case 'G':
                literalChar = null;
                return EscapeAtomKind.ZeroWidth;

            case 'd':
            case 'D':
            case 's':
            case 'S':
            case 'w':
            case 'W':
            case 'h':
            case 'H':
            case 'v':
            case 'V':
            case 'R':
            case 'X':
                literalChar = null;
                return EscapeAtomKind.Consuming;

            case 't':
                literalChar = '\t';
                return EscapeAtomKind.Consuming;
            case 'n':
                literalChar = '\n';
                return EscapeAtomKind.Consuming;
            case 'r':
                literalChar = '\r';
                return EscapeAtomKind.Consuming;
            case 'f':
                literalChar = '\f';
                return EscapeAtomKind.Consuming;
            case 'a':
                literalChar = '\a';
                return EscapeAtomKind.Consuming;
            case 'e':
                literalChar = '\u001B';
                return EscapeAtomKind.Consuming;

            case 'p':
            case 'P':
            case 'N':
            {
                if (index >= pattern.Length || pattern[index] != '{')
                {
                    throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid character property escape.");
                }

                int braceOffset = pattern.AsSpan(index + 1).IndexOf('}');
                if (braceOffset <= 0)
                {
                    throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed character property escape.");
                }

                index = index + 1 + braceOffset + 1;
                literalChar = null;
                return EscapeAtomKind.Consuming;
            }

            case 'x':
            {
                if (index < pattern.Length && pattern[index] == '{')
                {
                    index++;
                    int digits = 0;
                    while (index < pattern.Length && IsAsciiHexDigit(pattern[index]))
                    {
                        digits++;
                        index++;
                    }

                    if (digits == 0 || index >= pattern.Length || pattern[index] != '}')
                    {
                        throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid hex escape.");
                    }

                    index++;
                }
                else
                {
                    if (index + 2 > pattern.Length || !IsAsciiHexDigit(pattern[index]) || !IsAsciiHexDigit(pattern[index + 1]))
                    {
                        throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid hex escape.");
                    }

                    index += 2;
                }

                literalChar = null;
                return EscapeAtomKind.Consuming;
            }

            case 'u':
            {
                if (index + 4 > pattern.Length ||
                    !IsAsciiHexDigit(pattern[index]) ||
                    !IsAsciiHexDigit(pattern[index + 1]) ||
                    !IsAsciiHexDigit(pattern[index + 2]) ||
                    !IsAsciiHexDigit(pattern[index + 3]))
                {
                    throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid Unicode escape.");
                }

                index += 4;
                literalChar = null;
                return EscapeAtomKind.Consuming;
            }

            case 'c':
            {
                if (index >= pattern.Length)
                {
                    throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid control character escape.");
                }

                index++;
                literalChar = null;
                return EscapeAtomKind.Consuming;
            }

            case '0':
            {
                int octalCount = 0;
                while (octalCount < 3 && index < pattern.Length && pattern[index] is >= '0' and <= '7')
                {
                    octalCount++;
                    index++;
                }

                if (octalCount == 0)
                {
                    throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid octal escape.");
                }

                literalChar = null;
                return EscapeAtomKind.Consuming;
            }

            default:
            {
                if (char.IsAsciiLetter(esc))
                {
                    throw new SqlSecurityException("Databricks regexp_replace pattern contains a disallowed or unsupported escape sequence.");
                }

                literalChar = esc;
                return EscapeAtomKind.Consuming;
            }
        }
    }

    private static void ConsumeCharacterClass(string pattern, ref int index)
    {
        index++; // consume '['
        int depth = 1;
        bool allowNegation = true;
        bool atClassStart = true;

        while (index < pattern.Length && depth > 0)
        {
            char c = pattern[index++];
            if (allowNegation && c == '^')
            {
                allowNegation = false;
                continue;
            }

            allowNegation = false;
            if (c == '\\')
            {
                if (index >= pattern.Length)
                {
                    throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed character class escape.");
                }

                char esc = pattern[index++];
                if (esc is >= '1' and <= '9' or 'k')
                {
                    throw new SqlSecurityException("Databricks regexp_replace pattern must not contain backreferences.");
                }

                if (esc == 'Q')
                {
                    int endQuote = pattern.IndexOf(@"\E", index, StringComparison.Ordinal);
                    if (endQuote < 0)
                    {
                        throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed character class.");
                    }

                    index = endQuote + 2;
                }

                atClassStart = false;
            }
            else if (c == '[')
            {
                depth++;
                allowNegation = true;
                atClassStart = true;
            }
            else if (c == ']' && !atClassStart)
            {
                depth--;
                atClassStart = false;
            }
            else
            {
                atClassStart = false;
            }
        }

        if (depth != 0)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed character class.");
        }
    }

    private static SpecialGroupKind ConsumeSpecialGroupPrefix(string pattern, ref int index, Stack<GroupFrame> stack)
    {
        index += 2; // consume "(?"
        if (index >= pattern.Length)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed group.");
        }

        char kind = pattern[index];
        if (kind is '=' or '!')
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern must not contain lookaround assertions.");
        }

        if (kind == '<')
        {
            if (index + 1 >= pattern.Length)
            {
                throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed group.");
            }

            char next = pattern[index + 1];
            if (next is '=' or '!')
            {
                throw new SqlSecurityException("Databricks regexp_replace pattern must not contain lookaround assertions.");
            }

            index++; // consume '<'
            int nameStart = index;
            while (index < pattern.Length && (char.IsAsciiLetterOrDigit(pattern[index])))
            {
                index++;
            }

            if (index == nameStart || !char.IsAsciiLetter(pattern[nameStart]) || index >= pattern.Length || pattern[index] != '>')
            {
                throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid named group.");
            }

            index++; // consume '>'
            stack.Push(new GroupFrame { CaseInsensitive = stack.Peek().CaseInsensitive });
            return SpecialGroupKind.Group;
        }

        if (kind is ':' or '>')
        {
            index++;
            stack.Push(new GroupFrame { CaseInsensitive = stack.Peek().CaseInsensitive });
            return SpecialGroupKind.Group;
        }

        bool seenMinus = false;
        bool seenFlag = false;
        bool nextCaseInsensitive = stack.Peek().CaseInsensitive;

        while (index < pattern.Length)
        {
            char f = pattern[index];
            if (f == '-' && !seenMinus)
            {
                seenMinus = true;
                index++;
                continue;
            }

            if (f is 'i' or 'd' or 'm' or 's' or 'u' or 'U')
            {
                seenFlag = true;
                if (f == 'i')
                {
                    nextCaseInsensitive = !seenMinus;
                }

                index++;
                continue;
            }

            if (f == ')' && seenFlag)
            {
                index++;
                stack.Peek().CaseInsensitive = nextCaseInsensitive;
                return SpecialGroupKind.InlineFlagsOnly;
            }

            if (f == ':' && seenFlag)
            {
                index++;
                stack.Push(new GroupFrame { CaseInsensitive = nextCaseInsensitive });
                return SpecialGroupKind.Group;
            }

            throw new SqlSecurityException("Databricks regexp_replace pattern uses a disallowed group construct.");
        }

        throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed group.");
    }

    private static (int Min, int? Max) ConsumeQuantifier(string pattern, ref int index)
    {
        char q = pattern[index++];
        int min;
        int? max;

        switch (q)
        {
            case '*':
                min = 0;
                max = null;
                break;
            case '+':
                min = 1;
                max = null;
                break;
            case '?':
                min = 0;
                max = 1;
                break;
            case '{':
                (min, max) = ConsumeBracedQuantifier(pattern, ref index);
                break;
            default:
                throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid quantifier.");
        }

        // Single optional reluctant '?' or possessive '+' modifier.
        if (index < pattern.Length && pattern[index] is '?' or '+')
        {
            index++;
        }

        return (min, max);
    }

    private static (int Min, int? Max) ConsumeBracedQuantifier(string pattern, ref int index)
    {
        int min = ParseQuantifierBound(pattern, ref index);
        if (index >= pattern.Length)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed repetition quantifier.");
        }

        if (pattern[index] == '}')
        {
            index++;
            return (min, min);
        }

        if (pattern[index] != ',')
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid repetition quantifier.");
        }

        index++; // consume ','
        if (index >= pattern.Length)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains an unclosed repetition quantifier.");
        }

        if (pattern[index] == '}')
        {
            index++;
            return (min, null);
        }

        int max = ParseQuantifierBound(pattern, ref index);
        if (index >= pattern.Length || pattern[index] != '}' || max < min)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid repetition quantifier.");
        }

        index++;
        return (min, max);
    }

    private static int ParseQuantifierBound(string pattern, ref int index)
    {
        int start = index;
        int value = 0;
        while (index < pattern.Length && pattern[index] is >= '0' and <= '9')
        {
            value = value * 10 + (pattern[index] - '0');
            if (value > MaxBoundedRepeat)
            {
                throw new SqlSecurityException($"Databricks regexp_replace repetition bound exceeds maximum of {MaxBoundedRepeat}.");
            }

            index++;
        }

        if (index == start)
        {
            throw new SqlSecurityException("Databricks regexp_replace pattern contains an invalid repetition quantifier.");
        }

        return value;
    }

    private static bool IsAsciiHexDigit(char c) =>
        c is (>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F');
}
