namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using Autheris.Domain.Common;

/// <summary>
/// Raised when a dbt derived metric expression contains invalid syntax or an unsupported SQL function/construct.
/// Never swallowed into a silent <c>null</c>.
/// </summary>
public sealed class SemanticMetricExpressionException : InvalidOperationException
{
    public const string SyntaxInvalidCode = "EXPR_INVALID";
    public const string FunctionUnsupportedCode = "EXPR_UNSUPPORTED";

    public SemanticMetricExpressionException(string errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public string ErrorCode { get; }
}

/// <summary>
/// Recursive-descent parser, static analyzer, and evaluator for dbt derived metric expressions.
/// Supports arithmetic (<c>+</c>, <c>-</c>, <c>*</c>, <c>/</c>, unary signs, parentheses),
/// comparisons (<c>=</c>, <c>&lt;&gt;</c>, <c>!=</c>, <c>&lt;</c>, <c>&lt;=</c>, <c>&gt;</c>, <c>&gt;=</c>),
/// boolean logic (<c>AND</c>, <c>OR</c>, <c>NOT</c>, <c>IS NULL</c>, <c>IS NOT NULL</c>),
/// <c>CASE ... WHEN ... THEN ... ELSE ... END</c>, and SQL functions (<c>coalesce</c>, <c>nullif</c>, <c>abs</c>, <c>round</c>).
/// Any unsupported construct fails explicitly with <see cref="SemanticMetricExpressionException"/>.
/// </summary>
public static class SemanticMetricExpressionParser
{
    public const int MaxExpressionLength = 8192;
    public const int MaxTokenCount = 1024;
    public const int MaxAstNodes = 1024;
    private const int MaxAstDepth = 64;
    private const int MaxCachedExpressions = 1024;
    private static readonly ConcurrentDictionary<string, ExprNode> ParsedAstCache = new(StringComparer.Ordinal);

    public abstract record ExprNode;
    public sealed record LiteralNode(object? Value) : ExprNode;
    public sealed record IdentifierNode(string Name) : ExprNode;
    public sealed record UnaryNode(string Op, ExprNode Operand) : ExprNode;
    public sealed record BinaryNode(string Op, ExprNode Left, ExprNode Right) : ExprNode;
    public sealed record IsNullNode(ExprNode Operand, bool Negated) : ExprNode;
    public sealed record FunctionNode(string Name, IReadOnlyList<ExprNode> Arguments) : ExprNode;
    public sealed record CaseWhenBranch(ExprNode Condition, ExprNode Result);
    public sealed record CaseNode(ExprNode? Operand, IReadOnlyList<CaseWhenBranch> Branches, ExprNode? ElseResult) : ExprNode;

    public static ExprNode Parse(string expression)
    {
        if (string.IsNullOrWhiteSpace(expression))
        {
            throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "Metric expression must not be empty.");
        }

        if (expression.Length > MaxExpressionLength)
        {
            throw new SemanticMetricExpressionException(
                SemanticMetricExpressionException.SyntaxInvalidCode,
                $"Metric expression exceeds maximum length of {MaxExpressionLength} characters.");
        }

        if (ParsedAstCache.TryGetValue(expression, out var cached))
        {
            return cached;
        }

        var tokens = Tokenize(expression);
        var parser = new Parser(tokens);
        var node = parser.ParseOr(0);
        if (!parser.IsAtEnd)
        {
            throw new SemanticMetricExpressionException(
                SemanticMetricExpressionException.SyntaxInvalidCode,
                $"Unexpected token '{parser.Current.Text}' in metric expression.");
        }

        if (ParsedAstCache.Count < MaxCachedExpressions)
        {
            ParsedAstCache.TryAdd(expression, node);
        }

        return node;
    }

    public static HashSet<string> CollectIdentifiers(ExprNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stack = new Stack<ExprNode>();
        stack.Push(node);

        while (stack.Count > 0)
        {
            switch (stack.Pop())
            {
                case IdentifierNode id:
                    ids.Add(id.Name);
                    break;
                case UnaryNode u:
                    stack.Push(u.Operand);
                    break;
                case BinaryNode b:
                    stack.Push(b.Right);
                    stack.Push(b.Left);
                    break;
                case IsNullNode isn:
                    stack.Push(isn.Operand);
                    break;
                case FunctionNode fn:
                    for (int i = fn.Arguments.Count - 1; i >= 0; i--)
                    {
                        stack.Push(fn.Arguments[i]);
                    }

                    break;
                case CaseNode cs:
                    if (cs.ElseResult is not null) stack.Push(cs.ElseResult);
                    for (int i = cs.Branches.Count - 1; i >= 0; i--)
                    {
                        stack.Push(cs.Branches[i].Result);
                        stack.Push(cs.Branches[i].Condition);
                    }

                    if (cs.Operand is not null) stack.Push(cs.Operand);
                    break;
            }
        }

        return ids;
    }

    public static decimal? EvaluateDecimal(string expression, IReadOnlyDictionary<string, object?> values) =>
        EvaluateDecimal(Parse(expression), values);

    public static decimal? EvaluateDecimal(ExprNode ast, IReadOnlyDictionary<string, object?> values)
    {
        ArgumentNullException.ThrowIfNull(ast);
        ArgumentNullException.ThrowIfNull(values);

        try
        {
            var raw = Evaluate(ast, values);
            if (raw is null)
            {
                return null;
            }

            if (raw is bool b)
            {
                return b ? 1m : 0m;
            }

            return Math.Round(DecimalConversions.ToDecimal(raw), 6);
        }
        catch (OverflowException)
        {
            return null;
        }
    }

    public static object? Evaluate(ExprNode node, IReadOnlyDictionary<string, object?> values)
    {
        switch (node)
        {
            case LiteralNode lit:
                return lit.Value;

            case IdentifierNode id:
                return values.TryGetValue(id.Name, out var v) ? v : null;

            case UnaryNode u:
            {
                var operand = Evaluate(u.Operand, values);
                return u.Op switch
                {
                    "+" => operand is null ? null : DecimalConversions.ToDecimal(operand),
                    "-" => operand is null ? null : -DecimalConversions.ToDecimal(operand),
                    "NOT" => operand is null ? null : !ToBool(operand),
                    _ => throw new SemanticMetricExpressionException(SemanticMetricExpressionException.FunctionUnsupportedCode, $"Unsupported unary operator '{u.Op}'.")
                };
            }

            case IsNullNode isn:
            {
                var operand = Evaluate(isn.Operand, values);
                return isn.Negated ? operand is not null : operand is null;
            }

            case BinaryNode b:
                return EvaluateBinary(b, values);

            case FunctionNode fn:
                return EvaluateFunction(fn, values);

            case CaseNode cs:
                return EvaluateCase(cs, values);

            default:
                throw new SemanticMetricExpressionException(SemanticMetricExpressionException.FunctionUnsupportedCode, "Unsupported expression node.");
        }
    }

    private static object? EvaluateBinary(BinaryNode b, IReadOnlyDictionary<string, object?> values)
    {
        if (b.Op is "AND" or "OR")
        {
            var boolOp = b.Op;
            var boolRights = new Stack<ExprNode>();
            ExprNode boolCur = b;
            while (boolCur is BinaryNode bn && bn.Op == boolOp)
            {
                boolRights.Push(bn.Right);
                boolCur = bn.Left;
            }

            var accBool = ToNullableBool(Evaluate(boolCur, values));
            while (boolRights.Count > 0)
            {
                var rBool = ToNullableBool(Evaluate(boolRights.Pop(), values));
                accBool = boolOp == "AND"
                    ? (accBool == false || rBool == false ? false : (accBool == true && rBool == true ? true : null))
                    : (accBool == true || rBool == true ? true : (accBool == false && rBool == false ? false : null));
            }

            return accBool;
        }

        if (b.Op is "+" or "-" or "*" or "/")
        {
            var arithRights = new Stack<(string Op, ExprNode Right)>();
            ExprNode arithCur = b;
            while (arithCur is BinaryNode bn && bn.Op is "+" or "-" or "*" or "/")
            {
                arithRights.Push((bn.Op, bn.Right));
                arithCur = bn.Left;
            }

            var acc = Evaluate(arithCur, values);
            while (arithRights.Count > 0)
            {
                var (op, rightNode) = arithRights.Pop();
                var right = Evaluate(rightNode, values);
                if (acc is null || right is null)
                {
                    acc = null;
                    continue;
                }

                acc = op switch
                {
                    "+" => DecimalConversions.ToDecimal(acc) + DecimalConversions.ToDecimal(right),
                    "-" => DecimalConversions.ToDecimal(acc) - DecimalConversions.ToDecimal(right),
                    "*" => DecimalConversions.ToDecimal(acc) * DecimalConversions.ToDecimal(right),
                    "/" => DivideSafe(DecimalConversions.ToDecimal(acc), DecimalConversions.ToDecimal(right)),
                    _ => throw new SemanticMetricExpressionException(SemanticMetricExpressionException.FunctionUnsupportedCode, $"Unsupported binary operator '{op}'.")
                };
            }

            return acc;
        }

        var left = Evaluate(b.Left, values);
        var rightVal = Evaluate(b.Right, values);
        if (left is null || rightVal is null)
        {
            return null;
        }

        return b.Op switch
        {
            "=" => CompareValues(left, rightVal) == 0,
            "<>" => CompareValues(left, rightVal) != 0,
            "<" => CompareValues(left, rightVal) < 0,
            "<=" => CompareValues(left, rightVal) <= 0,
            ">" => CompareValues(left, rightVal) > 0,
            ">=" => CompareValues(left, rightVal) >= 0,
            _ => throw new SemanticMetricExpressionException(SemanticMetricExpressionException.FunctionUnsupportedCode, $"Unsupported binary operator '{b.Op}'.")
        };
    }

    private static object? EvaluateFunction(FunctionNode fn, IReadOnlyDictionary<string, object?> values)
    {
        switch (fn.Name)
        {
            case "coalesce":
                foreach (var arg in fn.Arguments)
                {
                    var v = Evaluate(arg, values);
                    if (v is not null)
                    {
                        return v;
                    }
                }

                return null;

            case "nullif":
            {
                var a = Evaluate(fn.Arguments[0], values);
                var b = Evaluate(fn.Arguments[1], values);
                if (a is null)
                {
                    return null;
                }

                return b is not null && CompareValues(a, b) == 0 ? null : a;
            }

            case "abs":
            {
                var v = Evaluate(fn.Arguments[0], values);
                return v is null ? null : Math.Abs(DecimalConversions.ToDecimal(v));
            }

            case "round":
            {
                var v = Evaluate(fn.Arguments[0], values);
                if (v is null)
                {
                    return null;
                }

                int digits = 0;
                if (fn.Arguments.Count == 2)
                {
                    var dVal = Evaluate(fn.Arguments[1], values);
                    if (dVal is null)
                    {
                        return null;
                    }

                    digits = Math.Clamp(Convert.ToInt32(DecimalConversions.ToDecimal(dVal), CultureInfo.InvariantCulture), 0, 12);
                }

                return Math.Round(DecimalConversions.ToDecimal(v), digits, MidpointRounding.AwayFromZero);
            }

            default:
                throw new SemanticMetricExpressionException(
                    SemanticMetricExpressionException.FunctionUnsupportedCode,
                    $"Function '{fn.Name}' is not supported in derived metric expressions.");
        }
    }

    private static object? EvaluateCase(CaseNode cs, IReadOnlyDictionary<string, object?> values)
    {
        if (cs.Operand is not null)
        {
            var target = Evaluate(cs.Operand, values);
            foreach (var branch in cs.Branches)
            {
                var cond = Evaluate(branch.Condition, values);
                if (target is not null && cond is not null && CompareValues(target, cond) == 0)
                {
                    return Evaluate(branch.Result, values);
                }
            }
        }
        else
        {
            foreach (var branch in cs.Branches)
            {
                var cond = Evaluate(branch.Condition, values);
                if (ToNullableBool(cond) == true)
                {
                    return Evaluate(branch.Result, values);
                }
            }
        }

        return cs.ElseResult is not null ? Evaluate(cs.ElseResult, values) : null;
    }

    private static decimal? DivideSafe(decimal left, decimal right) =>
        right == 0m ? null : left / right;

    private static bool ToBool(object value) => value switch
    {
        bool b => b,
        byte or sbyte or short or ushort or int or uint or long or ulong or float or double or decimal => DecimalConversions.ToDecimal(value) != 0m,
        _ => throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "Expected a boolean value in metric expression.")
    };

    private static bool? ToNullableBool(object? value) => value is null ? null : ToBool(value);

    private static int CompareValues(object left, object right)
    {
        if (IsNumeric(left) && IsNumeric(right))
        {
            return DecimalConversions.ToDecimal(left).CompareTo(DecimalConversions.ToDecimal(right));
        }

        if (left is bool lb && right is bool rb)
        {
            return lb.CompareTo(rb);
        }

        return string.Compare(
            Convert.ToString(left, CultureInfo.InvariantCulture),
            Convert.ToString(right, CultureInfo.InvariantCulture),
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsNumeric(object value) =>
        value is byte or sbyte or short or ushort or int or uint or long or ulong or float or double or decimal;

    private enum TokenKind
    {
        End,
        Number,
        String,
        Identifier,
        Plus,
        Minus,
        Star,
        Slash,
        LParen,
        RParen,
        Comma,
        Eq,
        Neq,
        Lt,
        Lte,
        Gt,
        Gte
    }

    private readonly record struct Token(TokenKind Kind, string Text);

    private static List<Token> Tokenize(string text)
    {
        var tokens = new List<Token>();
        void AddToken(TokenKind kind, string tokText)
        {
            if (tokens.Count >= MaxTokenCount)
            {
                throw new SemanticMetricExpressionException(
                    SemanticMetricExpressionException.SyntaxInvalidCode,
                    $"Metric expression exceeds maximum token count of {MaxTokenCount}.");
            }

            tokens.Add(new Token(kind, tokText));
        }

        int i = 0;
        while (i < text.Length)
        {
            char c = text[i];
            if (char.IsWhiteSpace(c))
            {
                i++;
                continue;
            }

            if (c == '\'')
            {
                i++;
                var sb = new StringBuilder();
                bool closed = false;
                while (i < text.Length)
                {
                    if (text[i] == '\'')
                    {
                        if (i + 1 < text.Length && text[i + 1] == '\'')
                        {
                            sb.Append('\'');
                            i += 2;
                            continue;
                        }

                        i++;
                        closed = true;
                        break;
                    }

                    sb.Append(text[i++]);
                }

                if (!closed)
                {
                    throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "Unterminated string literal in metric expression.");
                }

                AddToken(TokenKind.String, sb.ToString());
                continue;
            }

            if (char.IsAsciiDigit(c) || (c == '.' && i + 1 < text.Length && char.IsAsciiDigit(text[i + 1])))
            {
                int start = i;
                bool sawDot = false;
                while (i < text.Length && (char.IsAsciiDigit(text[i]) || (!sawDot && text[i] == '.')))
                {
                    if (text[i] == '.') sawDot = true;
                    i++;
                }

                AddToken(TokenKind.Number, text[start..i]);
                continue;
            }

            if (char.IsLetter(c) || c == '_')
            {
                int start = i;
                while (i < text.Length && (char.IsLetterOrDigit(text[i]) || text[i] == '_'))
                {
                    i++;
                }

                AddToken(TokenKind.Identifier, text[start..i]);
                continue;
            }

            switch (c)
            {
                case '+': AddToken(TokenKind.Plus, "+"); i++; break;
                case '-': AddToken(TokenKind.Minus, "-"); i++; break;
                case '*': AddToken(TokenKind.Star, "*"); i++; break;
                case '/': AddToken(TokenKind.Slash, "/"); i++; break;
                case '(': AddToken(TokenKind.LParen, "("); i++; break;
                case ')': AddToken(TokenKind.RParen, ")"); i++; break;
                case ',': AddToken(TokenKind.Comma, ","); i++; break;
                case '=': AddToken(TokenKind.Eq, "="); i++; break;
                case '!':
                    if (i + 1 < text.Length && text[i + 1] == '=')
                    {
                        AddToken(TokenKind.Neq, "!=");
                        i += 2;
                        break;
                    }

                    throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "Unexpected '!' token in metric expression.");
                case '<':
                    if (i + 1 < text.Length && text[i + 1] == '=')
                    {
                        AddToken(TokenKind.Lte, "<=");
                        i += 2;
                    }
                    else if (i + 1 < text.Length && text[i + 1] == '>')
                    {
                        AddToken(TokenKind.Neq, "<>");
                        i += 2;
                    }
                    else
                    {
                        AddToken(TokenKind.Lt, "<");
                        i++;
                    }

                    break;
                case '>':
                    if (i + 1 < text.Length && text[i + 1] == '=')
                    {
                        AddToken(TokenKind.Gte, ">=");
                        i += 2;
                    }
                    else
                    {
                        AddToken(TokenKind.Gt, ">");
                        i++;
                    }

                    break;
                default:
                    throw new SemanticMetricExpressionException(
                        SemanticMetricExpressionException.SyntaxInvalidCode,
                        $"Unsupported character '{c}' in metric expression.");
            }
        }

        tokens.Add(new Token(TokenKind.End, string.Empty));
        return tokens;
    }

    private struct Parser(List<Token> tokens)
    {
        private readonly List<Token> _tokens = tokens;
        private int _pos = 0;
        private int _nodeCount = 0;

        public readonly Token Current => _tokens[_pos];
        public readonly bool IsAtEnd => _tokens[_pos].Kind == TokenKind.End;

        private T TrackNode<T>(T node) where T : ExprNode
        {
            if (++_nodeCount > MaxAstNodes)
            {
                throw new SemanticMetricExpressionException(
                    SemanticMetricExpressionException.SyntaxInvalidCode,
                    $"Metric expression exceeds maximum AST node count of {MaxAstNodes}.");
            }

            return node;
        }

        private Token Advance() => _tokens[_pos++];

        private bool MatchKeyword(string kw)
        {
            if (Current.Kind == TokenKind.Identifier && string.Equals(Current.Text, kw, StringComparison.OrdinalIgnoreCase))
            {
                _pos++;
                return true;
            }

            return false;
        }

        private readonly bool CheckKeyword(string kw) =>
            Current.Kind == TokenKind.Identifier && string.Equals(Current.Text, kw, StringComparison.OrdinalIgnoreCase);

        private void ExpectKeyword(string kw)
        {
            if (!MatchKeyword(kw))
            {
                throw new SemanticMetricExpressionException(
                    SemanticMetricExpressionException.SyntaxInvalidCode,
                    $"Expected keyword '{kw}' in metric expression.");
            }
        }

        public ExprNode ParseOr(int depth)
        {
            GuardDepth(depth);
            var left = ParseAnd(depth + 1);
            while (MatchKeyword("OR"))
            {
                var right = ParseAnd(depth + 1);
                left = TrackNode(new BinaryNode("OR", left, right));
            }

            return left;
        }

        private ExprNode ParseAnd(int depth)
        {
            GuardDepth(depth);
            var left = ParseNot(depth + 1);
            while (MatchKeyword("AND"))
            {
                var right = ParseNot(depth + 1);
                left = TrackNode(new BinaryNode("AND", left, right));
            }

            return left;
        }

        private ExprNode ParseNot(int depth)
        {
            GuardDepth(depth);
            if (MatchKeyword("NOT"))
            {
                return TrackNode(new UnaryNode("NOT", ParseNot(depth + 1)));
            }

            return ParseComparison(depth + 1);
        }

        private ExprNode ParseComparison(int depth)
        {
            GuardDepth(depth);
            var left = ParseAdditive(depth + 1);
            if (MatchKeyword("IS"))
            {
                bool negated = MatchKeyword("NOT");
                ExpectKeyword("NULL");
                return TrackNode(new IsNullNode(left, negated));
            }

            string? op = Current.Kind switch
            {
                TokenKind.Eq => "=",
                TokenKind.Neq => "<>",
                TokenKind.Lt => "<",
                TokenKind.Lte => "<=",
                TokenKind.Gt => ">",
                TokenKind.Gte => ">=",
                _ => null
            };

            if (op is not null)
            {
                Advance();
                var right = ParseAdditive(depth + 1);
                return TrackNode(new BinaryNode(op, left, right));
            }

            return left;
        }

        private ExprNode ParseAdditive(int depth)
        {
            GuardDepth(depth);
            var left = ParseMultiplicative(depth + 1);
            while (Current.Kind is TokenKind.Plus or TokenKind.Minus)
            {
                var op = Advance().Text;
                var right = ParseMultiplicative(depth + 1);
                left = TrackNode(new BinaryNode(op, left, right));
            }

            return left;
        }

        private ExprNode ParseMultiplicative(int depth)
        {
            GuardDepth(depth);
            var left = ParseUnary(depth + 1);
            while (Current.Kind is TokenKind.Star or TokenKind.Slash)
            {
                var op = Advance().Text;
                var right = ParseUnary(depth + 1);
                left = TrackNode(new BinaryNode(op, left, right));
            }

            return left;
        }

        private ExprNode ParseUnary(int depth)
        {
            GuardDepth(depth);
            if (Current.Kind == TokenKind.Plus)
            {
                Advance();
                return TrackNode(new UnaryNode("+", ParseUnary(depth + 1)));
            }

            if (Current.Kind == TokenKind.Minus)
            {
                Advance();
                return TrackNode(new UnaryNode("-", ParseUnary(depth + 1)));
            }

            return ParsePrimary(depth + 1);
        }

        private ExprNode ParsePrimary(int depth)
        {
            GuardDepth(depth);
            var tok = Current;
            switch (tok.Kind)
            {
                case TokenKind.LParen:
                {
                    Advance();
                    var inner = ParseOr(depth + 1);
                    if (Current.Kind != TokenKind.RParen)
                    {
                        throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "Missing closing ')' in metric expression.");
                    }

                    Advance();
                    return inner;
                }

                case TokenKind.Number:
                {
                    Advance();
                    if (!decimal.TryParse(tok.Text, NumberStyles.Number, CultureInfo.InvariantCulture, out var num))
                    {
                        throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, $"Invalid numeric literal '{tok.Text}'.");
                    }

                    return TrackNode(new LiteralNode(num));
                }

                case TokenKind.String:
                    Advance();
                    return TrackNode(new LiteralNode(tok.Text));

                case TokenKind.Identifier:
                    return ParseIdentifierOrKeyword(depth);

                default:
                    throw new SemanticMetricExpressionException(
                        SemanticMetricExpressionException.SyntaxInvalidCode,
                        $"Unexpected token '{tok.Text}' in metric expression.");
            }
        }

        private ExprNode ParseIdentifierOrKeyword(int depth)
        {
            var ident = Advance().Text;
            var lower = ident.ToLowerInvariant();

            if (lower == "null") return TrackNode(new LiteralNode(null));
            if (lower == "true") return TrackNode(new LiteralNode(true));
            if (lower == "false") return TrackNode(new LiteralNode(false));
            if (lower == "case") return ParseCase(depth + 1);

            // Function call: ident(arg1, arg2, ...)
            if (Current.Kind == TokenKind.LParen)
            {
                Advance();
                var args = new List<ExprNode>();
                if (Current.Kind != TokenKind.RParen)
                {
                    args.Add(ParseOr(depth + 1));
                    while (Current.Kind == TokenKind.Comma)
                    {
                        Advance();
                        args.Add(ParseOr(depth + 1));
                    }
                }

                if (Current.Kind != TokenKind.RParen)
                {
                    throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, $"Missing ')' after arguments to '{ident}'.");
                }

                Advance();
                ValidateFunction(lower, args.Count);
                return TrackNode(new FunctionNode(lower, args));
            }

            if (lower is "when" or "then" or "else" or "end" or "and" or "or" or "not" or "is")
            {
                throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, $"Unexpected keyword '{ident}' in metric expression.");
            }

            return TrackNode(new IdentifierNode(ident));
        }

        private ExprNode ParseCase(int depth)
        {
            GuardDepth(depth);
            ExprNode? operand = null;
            if (!CheckKeyword("WHEN"))
            {
                operand = ParseOr(depth + 1);
            }

            var branches = new List<CaseWhenBranch>();
            while (MatchKeyword("WHEN"))
            {
                var cond = ParseOr(depth + 1);
                ExpectKeyword("THEN");
                var result = ParseOr(depth + 1);
                branches.Add(new CaseWhenBranch(cond, result));
            }

            if (branches.Count == 0)
            {
                throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "CASE expression requires at least one WHEN branch.");
            }

            ExprNode? elseResult = null;
            if (MatchKeyword("ELSE"))
            {
                elseResult = ParseOr(depth + 1);
            }

            ExpectKeyword("END");
            return TrackNode(new CaseNode(operand, branches, elseResult));
        }

        private static void ValidateFunction(string lowerName, int argCount)
        {
            switch (lowerName)
            {
                case "coalesce":
                    if (argCount < 1)
                    {
                        throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "coalesce() requires at least 1 argument.");
                    }

                    return;
                case "nullif":
                    if (argCount != 2)
                    {
                        throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "nullif() requires exactly 2 arguments.");
                    }

                    return;
                case "abs":
                    if (argCount != 1)
                    {
                        throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "abs() requires exactly 1 argument.");
                    }

                    return;
                case "round":
                    if (argCount is < 1 or > 2)
                    {
                        throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "round() requires 1 or 2 arguments.");
                    }

                    return;
                default:
                    throw new SemanticMetricExpressionException(
                        SemanticMetricExpressionException.FunctionUnsupportedCode,
                        $"Function '{lowerName}' is not supported in derived metric expressions.");
            }
        }

        private static void GuardDepth(int depth)
        {
            if (depth > MaxAstDepth)
            {
                throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "Metric expression exceeds maximum nesting depth.");
            }
        }
    }
}
