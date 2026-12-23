namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Text;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using System.Linq;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using Xunit;

/// <summary>The semantic WebSQL filter text is rendered from the syntax tree by the ANSI generator, so it keeps its meaning.</summary>
public sealed class SemanticWebSqlPredicateRenderingTests
{
    [Theory]
    [InlineData("(region = 'EU' OR region = 'US') AND channel = 'web'")]
    [InlineData("(a - b) * c > 10")]
    [InlineData("a - (b - c) > 1")]
    [InlineData("NOT (a = 1 OR b = 2)")]
    [InlineData("name LIKE 'a!%b%' ESCAPE '!'")]
    [InlineData("a IN (1, 2, 3) AND (b BETWEEN 1 AND 5 OR c IS NULL)")]
    public void Render_KeepsTheTreeOfTheParsedPredicate(string predicate)
    {
        var first = Parse(predicate);

        var rendered = Render(first);

        Shape(Parse(rendered)).ShouldBe(Shape(first), rendered);
    }

    [Fact]
    public void Render_KeepsTheParenthesesOfAnOrInsideAnAnd()
    {
        var rendered = Render(Parse("(region = 'EU' OR region = 'US') AND channel = 'web'"));

        rendered.ShouldContain("(");
        rendered.IndexOf("OR", StringComparison.Ordinal).ShouldBeLessThan(rendered.IndexOf("AND", StringComparison.Ordinal));
        Shape(Parse(rendered)).ShouldNotBe(Shape(Parse("region = 'EU' OR (region = 'US' AND channel = 'web')")));
    }

    [Fact]
    public void Render_KeepsTheEscapeClauseOfLike()
    {
        Render(Parse("name LIKE 'a!%b%' ESCAPE '!'")).ShouldContain("ESCAPE");
    }

    [Fact]
    public void Render_ParseRender_GivesTheSameTree_ForGeneratedPredicates()
    {
        var failures = new List<(string Text, string Rendered, string Before, string After)>();
        for (int seed = 0; seed < 300; seed++)
        {
            var generator = new Generator(new Random(seed));
            foreach (var text in new[] { generator.Boolean(0), generator.Boolean(1), generator.Boolean(4) })
            {
                var first = Parse(text);
                var rendered = Render(first);
                var again = Parse(rendered);
                if (Shape(again) != Shape(first))
                {
                    failures.Add((text, rendered, new Unquote().Visit(first).ToString(), new Unquote().Visit(again).ToString()));
                }
            }
        }

        var smallest = failures.OrderBy(f => f.Text.Length).FirstOrDefault();
        (smallest.Text is null).ShouldBeTrue($"{failures.Count} failures; smallest: {smallest.Text}\n=> {smallest.Rendered}\nbefore: {smallest.Before}\nafter: {smallest.After}");
    }

    /// <summary>The fingerprint of the tree without the quoting of identifiers (the generator quotes them, the source text may not).</summary>
    private static string Shape(Expression expression) =>
        AstFingerprint.Compute(new Unquote().Visit(expression));

    /// <summary>
    /// Brings a tree to a canonical form: identifiers unquoted, and chains of the same AND or OR flattened to the left. The generator
    /// writes <c>a AND b AND c</c> for both <c>(a AND b) AND c</c> and <c>a AND (b AND c)</c>; both mean the same, so the shape of an
    /// associative chain is not part of the comparison. Nesting of different operators, NOT and arithmetic stays exact.
    /// </summary>
    private sealed class Unquote : TrinoSqlEngine.Ast.Visitors.SqlAstRewriter
    {
        public override SqlNode Visit(SqlNode node)
        {
            if (node is SqlIdentifier identifier)
            {
                return identifier with { IsQuoted = false };
            }

            if (node is BinaryExpression { Operator: BinaryOperator.And or BinaryOperator.Or } chain)
            {
                var leaves = new List<Expression>();
                Flatten(chain, chain.Operator, leaves);
                var result = (Expression)Visit(leaves[0]);
                for (int i = 1; i < leaves.Count; i++)
                {
                    result = new BinaryExpression(result, chain.Operator, (Expression)Visit(leaves[i]));
                }

                return result;
            }

            return base.Visit(node);
        }

        private static void Flatten(Expression expression, BinaryOperator op, List<Expression> leaves)
        {
            if (expression is BinaryExpression bin && bin.Operator == op)
            {
                Flatten(bin.Left, op, leaves);
                Flatten(bin.Right, op, leaves);
            }
            else
            {
                leaves.Add(expression);
            }
        }
    }

    private static Expression Parse(string text)
    {
        var (tree, _) = FastSqlEngine.Default.ParseExpression(text.AsMemory(), SqlTokenSecurityOptions.Strict);
        return new SqlAstBuilder(new AstBuilderOptions { EnforceFunctionPolicy = false, EnforceReadOnlyQueries = true }).BuildStandaloneExpression(tree);
    }

    private static string Render(Expression expression) =>
        SemanticWebSqlParser.RenderExpressionSql(
            expression,
            new Dictionary<string, object?>(),
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase));

    private sealed class Generator(Random random)
    {
        private static readonly string[] Columns = ["a", "b", "c", "region"];

        public string Boolean(int depth)
        {
            if (depth <= 0)
            {
                return Predicate();
            }

            return random.Next(6) switch
            {
                0 => $"({Boolean(depth - 1)} AND {Boolean(depth - 1)})",
                1 => $"({Boolean(depth - 1)} OR {Boolean(depth - 1)})",
                2 => $"NOT ({Boolean(depth - 1)})",
                3 => $"{Boolean(depth - 1)} AND {Boolean(depth - 1)}",
                4 => $"{Boolean(depth - 1)} OR ({Boolean(depth - 1)} AND {Boolean(depth - 1)})",
                _ => Predicate()
            };
        }

        private string Predicate() => random.Next(6) switch
        {
            0 => $"{Arithmetic(2)} {Comparison()} {Arithmetic(2)}",
            1 => $"{Column()} LIKE '{Pattern()}' ESCAPE '!'",
            2 => $"{Column()} NOT LIKE '{Pattern()}'",
            3 => $"{Column()} IN ({random.Next(10)}, {random.Next(10)})",
            4 => $"{Column()} BETWEEN {random.Next(10)} AND {random.Next(10, 20)}",
            _ => $"{Column()} IS {(random.Next(2) == 0 ? "NULL" : "NOT NULL")}"
        };

        private string Arithmetic(int depth)
        {
            if (depth <= 0 || random.Next(3) == 0)
            {
                return random.Next(2) == 0 ? Column() : random.Next(100).ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            var op = new[] { "+", "-", "*", "/" }[random.Next(4)];
            var left = Arithmetic(depth - 1);
            var right = Arithmetic(depth - 1);
            return random.Next(3) switch
            {
                0 => $"({left} {op} {right})",
                1 => $"({left}) {op} ({right})",
                _ => $"{left} {op} ({right})"
            };
        }

        private string Comparison() => new[] { "=", "<>", "<", "<=", ">", ">=" }[random.Next(6)];

        private string Column() => Columns[random.Next(Columns.Length)];

        private string Pattern()
        {
            var sb = new StringBuilder();
            for (int i = 0; i < 1 + random.Next(4); i++)
            {
                sb.Append(new[] { "a", "b", "%", "_", "!%", "!_" }[random.Next(6)]);
            }

            return sb.ToString();
        }
    }
}
