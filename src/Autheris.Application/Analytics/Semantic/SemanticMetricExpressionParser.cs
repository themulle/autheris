namespace Autheris.Application.Analytics.Semantic;

using System;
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
    private const int MaxAstDepth = 64;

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

        var tokens = Tokenize(expression);
        var parser = new Parser(tokens);
        var node = parser.ParseOr(0);
        if (!parser.IsAtEnd)
        {
            throw new SemanticMetricExpressionException(
                SemanticMetricExpressionException.SyntaxInvalidCode,
                $"Unexpected token '{parser.Current.Text}' in metric expression.");
        }

        return node;
    }

    public static HashSet<string> CollectIdentifiers(ExprNode node)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Collect(node, ids);
        return ids;

        static void Collect(ExprNode n, HashSet<string> target)
        {
            switch (n)
            {
                case IdentifierNode id:
                    target.Add(id.Name);
                    break;
                case UnaryNode u:
                    Collect(u.Operand, target);
                    break;
                case BinaryNode b:
                    Collect(b.Left, target);
                    Collect(b.Right, target);
                    break;
                case IsNullNode isn:
                    Collect(isn.Operand, target);
                    break;
                case FunctionNode fn:
                    foreach (var arg in fn.Arguments) Collect(arg, target);
                    break;
                case CaseNode cs:
                    if (cs.Operand is not null) Collect(cs.Operand, target);
                    foreach (var br in cs.Branches)
                    {
                        Collect(br.Condition, target);
                        Collect(br.Result, target);
                    }

                    if (cs.ElseResult is not null) Collect(cs.ElseResult, target);
                    break;
            }
        }
    }

    public static decimal? EvaluateDecimal(string expression, IReadOnlyDictionary<string, object?> values)
    {
        var ast = Parse(expression);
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
        if (b.Op == "AND")
        {
            var l = ToNullableBool(Evaluate(b.Left, values));
            var r = ToNullableBool(Evaluate(b.Right, values));
            if (l == false || r == false) return false;
            if (l == true && r == true) return true;
            return null;
        }

        if (b.Op == "OR")
        {
            var l = ToNullableBool(Evaluate(b.Left, values));
            var r = ToNullableBool(Evaluate(b.Right, values));
            if (l == true || r == true) return true;
            if (l == false && r == false) return false;
            return null;
        }

        var left = Evaluate(b.Left, values);
        var right = Evaluate(b.Right, values);
        if (left is null || right is null)
        {
            return null;
        }

        return b.Op switch
        {
            "+" => DecimalConversions.ToDecimal(left) + DecimalConversions.ToDecimal(right),
            "-" => DecimalConversions.ToDecimal(left) - DecimalConversions.ToDecimal(right),
            "*" => DecimalConversions.ToDecimal(left) * DecimalConversions.ToDecimal(right),
            "/" => DivideSafe(DecimalConversions.ToDecimal(left), DecimalConversions.ToDecimal(right)),
            "=" => CompareValues(left, right) == 0,
            "<>" => CompareValues(left, right) != 0,
            "<" => CompareValues(left, right) < 0,
            "<=" => CompareValues(left, right) <= 0,
            ">" => CompareValues(left, right) > 0,
            ">=" => CompareValues(left, right) >= 0,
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

                tokens.Add(new Token(TokenKind.String, sb.ToString()));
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

                tokens.Add(new Token(TokenKind.Number, text[start..i]));
                continue;
            }

            if (char.IsLetter(c) || c == '_')
            {
                int start = i;
                while (i < text.Length && (char.IsLetterOrDigit(text[i]) || text[i] == '_'))
                {
                    i++;
                }

                tokens.Add(new Token(TokenKind.Identifier, text[start..i]));
                continue;
            }

            switch (c)
            {
                case '+': tokens.Add(new Token(TokenKind.Plus, "+")); i++; break;
                case '-': tokens.Add(new Token(TokenKind.Minus, "-")); i++; break;
                case '*': tokens.Add(new Token(TokenKind.Star, "*")); i++; break;
                case '/': tokens.Add(new Token(TokenKind.Slash, "/")); i++; break;
                case '(': tokens.Add(new Token(TokenKind.LParen, "(")); i++; break;
                case ')': tokens.Add(new Token(TokenKind.RParen, ")")); i++; break;
                case ',': tokens.Add(new Token(TokenKind.Comma, ",")); i++; break;
                case '=': tokens.Add(new Token(TokenKind.Eq, "=")); i++; break;
                case '!':
                    if (i + 1 < text.Length && text[i + 1] == '=')
                    {
                        tokens.Add(new Token(TokenKind.Neq, "!="));
                        i += 2;
                        break;
                    }

                    throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, "Unexpected '!' token in metric expression.");
                case '<':
                    if (i + 1 < text.Length && text[i + 1] == '=')
                    {
                        tokens.Add(new Token(TokenKind.Lte, "<="));
                        i += 2;
                    }
                    else if (i + 1 < text.Length && text[i + 1] == '>')
                    {
                        tokens.Add(new Token(TokenKind.Neq, "<>"));
                        i += 2;
                    }
                    else
                    {
                        tokens.Add(new Token(TokenKind.Lt, "<"));
                        i++;
                    }

                    break;
                case '>':
                    if (i + 1 < text.Length && text[i + 1] == '=')
                    {
                        tokens.Add(new Token(TokenKind.Gte, ">="));
                        i += 2;
                    }
                    else
                    {
                        tokens.Add(new Token(TokenKind.Gt, ">"));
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

        public readonly Token Current => _tokens[_pos];
        public readonly bool IsAtEnd => _tokens[_pos].Kind == TokenKind.End;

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
                left = new BinaryNode("OR", left, right);
            }

            return left;
        }

        private ExprNode ParseAnd(int depth)
        {
            var left = ParseNot(depth + 1);
            while (MatchKeyword("AND"))
            {
                var right = ParseNot(depth + 1);
                left = new BinaryNode("AND", left, right);
            }

            return left;
        }

        private ExprNode ParseNot(int depth)
        {
            if (MatchKeyword("NOT"))
            {
                return new UnaryNode("NOT", ParseNot(depth + 1));
            }

            return ParseComparison(depth + 1);
        }

        private ExprNode ParseComparison(int depth)
        {
            var left = ParseAdditive(depth + 1);
            if (MatchKeyword("IS"))
            {
                bool negated = MatchKeyword("NOT");
                ExpectKeyword("NULL");
                return new IsNullNode(left, negated);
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
                return new BinaryNode(op, left, right);
            }

            return left;
        }

        private ExprNode ParseAdditive(int depth)
        {
            var left = ParseMultiplicative(depth + 1);
            while (Current.Kind is TokenKind.Plus or TokenKind.Minus)
            {
                var op = Advance().Text;
                var right = ParseMultiplicative(depth + 1);
                left = new BinaryNode(op, left, right);
            }

            return left;
        }

        private ExprNode ParseMultiplicative(int depth)
        {
            var left = ParseUnary(depth + 1);
            while (Current.Kind is TokenKind.Star or TokenKind.Slash)
            {
                var op = Advance().Text;
                var right = ParseUnary(depth + 1);
                left = new BinaryNode(op, left, right);
            }

            return left;
        }

        private ExprNode ParseUnary(int depth)
        {
            if (Current.Kind == TokenKind.Plus)
            {
                Advance();
                return new UnaryNode("+", ParseUnary(depth + 1));
            }

            if (Current.Kind == TokenKind.Minus)
            {
                Advance();
                return new UnaryNode("-", ParseUnary(depth + 1));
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

                    return new LiteralNode(num);
                }

                case TokenKind.String:
                    Advance();
                    return new LiteralNode(tok.Text);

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

            if (lower == "null") return new LiteralNode(null);
            if (lower == "true") return new LiteralNode(true);
            if (lower == "false") return new LiteralNode(false);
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
                return new FunctionNode(lower, args);
            }

            if (lower is "when" or "then" or "else" or "end" or "and" or "or" or "not" or "is")
            {
                throw new SemanticMetricExpressionException(SemanticMetricExpressionException.SyntaxInvalidCode, $"Unexpected keyword '{ident}' in metric expression.");
            }

            return new IdentifierNode(ident);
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
            return new CaseNode(operand, branches, elseResult);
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
