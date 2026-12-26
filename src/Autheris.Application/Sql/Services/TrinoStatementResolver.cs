namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using Antlr4.Runtime;
using Antlr4.Runtime.Tree;
using Autheris.Application.Sql;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>A change of the client session that the response headers of a statement announce.</summary>
/// <param name="UpdateType">The statement name in the response (<c>updateType</c>); clients take over session changes only with it.</param>
public sealed record TrinoSessionUpdate(
    string UpdateType,
    string? SetCatalog = null,
    string? SetSchema = null,
    (string Name, string Sql)? AddedPrepare = null,
    string? DeallocatedPrepare = null);

/// <summary>What a Trino request asks for after prepared statements and session defaults are applied.</summary>
/// <param name="Sql">The statement to run, or null when nothing is run (<c>PREPARE</c>, <c>DEALLOCATE PREPARE</c>, <c>DESCRIBE INPUT</c>).</param>
/// <param name="DataSource">The data source of the request, or null when every table names its catalog.</param>
public sealed record TrinoResolvedStatement(
    string? Sql,
    string? DataSource,
    TrinoSession Session,
    TrinoSessionUpdate? Update = null)
{
    /// <summary>The values of <c>USING</c> as typed bind parameters of <see cref="Sql"/>; null without values.</summary>
    public IReadOnlyDictionary<string, object?>? Parameters { get; init; }

    /// <summary>For <c>DESCRIBE INPUT</c>: the number of parameters of the prepared statement. Their types are not derived.</summary>
    public int? DescribedParameters { get; init; }
}

/// <summary>
/// Turns the statement of a Trino client into the plain statement the governed path runs. <c>EXECUTE</c>, <c>EXECUTE IMMEDIATE</c> and
/// <c>DESCRIBE OUTPUT</c> become the statement they stand for, with the <c>USING</c> values as bind parameters; unqualified table names
/// take the session catalog and schema. The result is governed, priced and audited like the same statement sent directly. Prepared
/// statements live in the client, so nothing is stored here. Text that does not parse is passed on unchanged and refused by the pipeline.
/// </summary>
public static class TrinoStatementResolver
{
    /// <summary>Most values one <c>EXECUTE ... USING</c> may carry.</summary>
    public const int MaxParameters = 1_000;

    private const string ParameterPrefix = "trino_";

    /// <summary>Marks a session keyword (<c>current_user</c>) that was turned into a function call.</summary>
    internal const string SessionFunctionPrefix = "trino_session_";

    private static readonly SqlTokenSecurityOptions ParseOptions = new() { AllowTrailingStatementTerminator = true };

    /// <param name="sql">The request body.</param>
    /// <param name="session">The declared session.</param>
    /// <param name="prepared">The prepared statements the client sent along.</param>
    public static TrinoResolvedStatement Resolve(string sql, TrinoSession session, IReadOnlyDictionary<string, string> prepared)
    {
        ArgumentNullException.ThrowIfNull(sql);
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(prepared);
        try
        {
            return TryParse(sql) is { } tree
                ? Resolve(sql, tree, session, prepared)
                : new TrinoResolvedStatement(sql, session.Catalog, session);
        }
        catch (InsufficientExecutionStackException)
        {
            throw new TrinoStatementException("STACK_OVERFLOW", "The statement is nested too deeply.");
        }
    }

    private static TrinoResolvedStatement Resolve(
        string sql, SqlBaseParser.SingleStatementContext tree, TrinoSession session, IReadOnlyDictionary<string, string> prepared)
    {
        switch (tree.statement())
        {
            case SqlBaseParser.PrepareContext prepare:
                EnsurePreparable(prepare.statement());
                var update = new TrinoSessionUpdate("PREPARE", AddedPrepare: (Name(prepare.identifier()), Slice(sql, prepare.statement())));
                return new TrinoResolvedStatement(null, null, session, update);

            case SqlBaseParser.DeallocateContext deallocate:
                Prepared(prepared, Name(deallocate.identifier()));
                return new TrinoResolvedStatement(null, null, session, new TrinoSessionUpdate("DEALLOCATE", DeallocatedPrepare: Name(deallocate.identifier())));

            case SqlBaseParser.ExecuteContext execute:
                return Inner(Prepared(prepared, Name(execute.identifier())), Values(execute.expression()), session);

            case SqlBaseParser.ExecuteImmediateContext immediate:
                return Inner(StringValue(immediate.@string()), Values(immediate.expression()), session);

            case SqlBaseParser.DescribeInputContext input:
                var count = CountParameters(Parse(Prepared(prepared, Name(input.identifier()))));
                return new TrinoResolvedStatement(null, null, session) { DescribedParameters = count };

            case SqlBaseParser.DescribeOutputContext output:
                return DescribeOutput(Prepared(prepared, Name(output.identifier())), session);

            case SqlBaseParser.DescribeQueryOutputContext query:
                return DescribeOutput(Slice(sql, query.rootQuery()), session);

            case SqlBaseParser.UseContext use:
                var catalog = use.catalog is null ? null : Name(use.catalog);
                if (catalog is null && session.Catalog is null)
                {
                    throw new TrinoStatementException("MISSING_CATALOG_NAME", "Catalog must be specified when session catalog is not set.");
                }

                return new TrinoResolvedStatement(sql, null, session, new TrinoSessionUpdate("USE", catalog, Name(use.schema)));

            case SqlBaseParser.SetSessionContext or SqlBaseParser.ResetSessionContext or SqlBaseParser.SetSessionAuthorizationContext or
                SqlBaseParser.ResetSessionAuthorizationContext or SqlBaseParser.SetRoleContext or SqlBaseParser.SetPathContext or
                SqlBaseParser.SetTimeZoneContext:
                throw TrinoStatementException.NotSupported("Changing session properties, roles, path or time zone");

            case SqlBaseParser.StartTransactionContext or SqlBaseParser.CommitContext or SqlBaseParser.RollbackContext:
                throw TrinoStatementException.NotSupported("A transaction block");

            default:
                return Inner(sql, [], session, tree);
        }
    }

    /// <summary>The statement itself with NULL parameters; the statement manager returns its columns instead of its rows.</summary>
    private static TrinoResolvedStatement DescribeOutput(string sql, TrinoSession session)
    {
        var tree = Parse(sql);
        return Inner(sql, [.. Enumerable.Repeat<object?>(null, CountParameters(tree))], session with { DescribeOutput = true }, tree, describe: true);
    }

    private static TrinoResolvedStatement Inner(
        string sql, IReadOnlyList<object?> values, TrinoSession session, SqlBaseParser.SingleStatementContext? tree = null, bool describe = false)
    {
        // a tree is handed over only for a statement the client sent directly, or one that is described
        var direct = tree is not null && !describe;
        tree ??= Parse(sql);
        EnsurePreparable(tree.statement(), direct);
        var walk = new Walk(session);
        walk.Visit(tree, ImmutableHashSet<string>.Empty);
        if (walk.Placeholders.Count != values.Count)
        {
            throw new TrinoStatementException(
                "INVALID_PARAMETER_USAGE",
                string.Create(CultureInfo.InvariantCulture, $"Incorrect number of parameters: expected {walk.Placeholders.Count} but found {values.Count}"));
        }

        var edits = new List<(int Index, int Length, string Text)>();
        Dictionary<string, object?>? parameters = null;
        for (var i = 0; i < values.Count; i++)
        {
            var (token, isRowCount) = walk.Placeholders[i];
            if (isRowCount)
            {
                // the grammar has no expression after LIMIT and OFFSET, so the checked number is written, never the client's text
                edits.Add((token.StartIndex, 1, RowCount(values[i], describe).ToString(CultureInfo.InvariantCulture)));
                continue;
            }

            if (values[i] is null)
            {
                // a NULL has no type a source could bind it with (PostgreSQL refuses integer = text); the keyword works in every place
                edits.Add((token.StartIndex, 1, "NULL"));
                continue;
            }

            var name = ParameterPrefix + (i + 1).ToString(CultureInfo.InvariantCulture);
            (parameters ??= new Dictionary<string, object?>(StringComparer.Ordinal))[name] = values[i];
            edits.Add((token.StartIndex, 1, "@" + name));
        }

        var dataSource = walk.Qualify(edits);
        if (tree.statement() is SqlBaseParser.StatementDefaultContext)
        {
            walk.ShortenQualifiers(edits);
        }

        return new TrinoResolvedStatement(Apply(sql, edits), dataSource, session) { Parameters = parameters };
    }

    private static long RowCount(object? value, bool describe) => value switch
    {
        int and >= 0 or long and >= 0 => Convert.ToInt64(value, CultureInfo.InvariantCulture),
        null when describe => 1,
        _ => throw new TrinoStatementException("TYPE_MISMATCH", "LIMIT and OFFSET need a parameter that is a non-negative whole number.")
    };

    private static string Apply(string sql, List<(int Index, int Length, string Text)> edits)
    {
        if (edits.Count == 0)
        {
            return sql;
        }

        var result = new StringBuilder(sql.Length + (edits.Count * 16));
        var position = 0;
        foreach (var (index, length, text) in edits.OrderBy(static e => e.Index))
        {
            result.Append(sql, position, index - position).Append(text);
            position = index + length;
        }

        return result.Append(sql, position, sql.Length - position).ToString();
    }

    /// <summary>Statements that control the session cannot be prepared, and an EXECUTE never leads to another one.</summary>
    private static void EnsurePreparable(SqlBaseParser.StatementContext statement, bool direct = false)
    {
        if (!direct && statement is SqlBaseParser.PrepareContext or SqlBaseParser.ExecuteContext or SqlBaseParser.ExecuteImmediateContext or
            SqlBaseParser.DeallocateContext or SqlBaseParser.DescribeInputContext or SqlBaseParser.DescribeOutputContext or
            SqlBaseParser.DescribeQueryOutputContext or SqlBaseParser.UseContext or SqlBaseParser.SetSessionContext or
            SqlBaseParser.ResetSessionContext or SqlBaseParser.StartTransactionContext or SqlBaseParser.CommitContext or SqlBaseParser.RollbackContext)
        {
            throw TrinoStatementException.NotSupported("This statement type as a prepared statement");
        }
    }

    private static string Prepared(IReadOnlyDictionary<string, string> prepared, string name) =>
        prepared.TryGetValue(name, out var sql) ? sql : throw new TrinoStatementException("NOT_FOUND", $"Prepared statement not found: {name}");

    internal static SqlBaseParser.SingleStatementContext Parse(string sql) => FastSqlEngine.Default.Parse(sql.AsMemory(), ParseOptions).Tree;

    /// <summary>The syntax tree, or null when the text does not parse. An exhausted parser is not a syntax error and is reported.</summary>
    internal static SqlBaseParser.SingleStatementContext? TryParse(string sql)
    {
        try
        {
            return Parse(sql);
        }
        catch (Exception ex) when (ex is not OperationCanceledException { InnerException: TimeoutException })
        {
            return null;
        }
    }

    /// <summary><c>current_user</c>, <c>current_catalog</c> and <c>current_schema</c> as function calls, the form the syntax tree can hold.</summary>
    internal static string SessionFunctionsAsCalls(string sql, IParseTree tree)
    {
        if (!sql.Contains("current_", StringComparison.OrdinalIgnoreCase))
        {
            return sql;
        }

        var edits = new List<(int Index, int Length, string Text)>();
        var pending = new Stack<IParseTree>([tree]);
        while (pending.TryPop(out var node))
        {
            if (node is SqlBaseParser.CurrentUserContext or SqlBaseParser.CurrentCatalogContext or SqlBaseParser.CurrentSchemaContext)
            {
                var token = ((ParserRuleContext)node).Start;
                edits.Add((token.StartIndex, token.StopIndex - token.StartIndex + 1, SessionFunctionPrefix + token.Text.ToLowerInvariant() + "()"));
                continue;
            }

            for (var i = 0; i < node.ChildCount; i++)
            {
                pending.Push(node.GetChild(i));
            }
        }

        return Apply(sql, edits);
    }

    private static int CountParameters(SqlBaseParser.SingleStatementContext tree)
    {
        var walk = new Walk(TrinoSession.Empty);
        walk.Visit(tree, ImmutableHashSet<string>.Empty);
        return walk.Placeholders.Count;
    }

    private static string Slice(string sql, ParserRuleContext context) => sql[context.Start.StartIndex..(context.Stop.StopIndex + 1)];

    private static string Name(SqlBaseParser.IdentifierContext identifier) => SqlIdentifierHelper.NormalizeIdentifier(identifier.GetText());

    private static string StringValue(SqlBaseParser.StringContext text) =>
        text is SqlBaseParser.BasicStringLiteralContext
            ? SqlIdentifierHelper.UnquoteStringLiteral(text.GetText())
            : throw TrinoStatementException.NotSupported("A Unicode string literal (U&'...')");

    private static List<object?> Values(SqlBaseParser.ExpressionContext[] expressions)
    {
        if (expressions.Length > MaxParameters)
        {
            throw new TrinoStatementException("TOO_MANY_ARGUMENTS", string.Create(CultureInfo.InvariantCulture, $"At most {MaxParameters} parameters are accepted."));
        }

        return [.. expressions.Select(Value)];
    }

    /// <summary>The typed value of one <c>USING</c> expression. Clients send literals; any other expression is refused, never evaluated.</summary>
    private static object? Value(SqlBaseParser.ExpressionContext expression)
    {
        IParseTree node = expression;
        while (node is not (SqlBaseParser.LiteralContext or SqlBaseParser.CastContext or SqlBaseParser.ArithmeticUnaryContext) && node.ChildCount == 1)
        {
            node = node.GetChild(0);
        }

        var value = node switch
        {
            SqlBaseParser.CastContext cast when cast.expression().GetText().Equals("NULL", StringComparison.OrdinalIgnoreCase) => (true, null),
            SqlBaseParser.ArithmeticUnaryContext { ChildCount: 2 } unary when unary.MINUS() is not null && Literal(unary.valueExpression()) is (true, { } number) => Negate(number),
            _ => Literal(node)
        };
        return value.Known ? value.Value : throw TrinoStatementException.NotSupported("A parameter that is not a scalar literal");
    }

    private static (bool Known, object? Value) Negate(object number) => number switch
    {
        int i => (true, -i),
        long l => (true, -l),
        decimal d => (true, -d),
        double f => (true, -f),
        _ => (false, null)
    };

    private static (bool Known, object? Value) Literal(IParseTree node)
    {
        while (node is not SqlBaseParser.LiteralContext && node.ChildCount == 1)
        {
            node = node.GetChild(0);
        }

        switch (node)
        {
            case SqlBaseParser.NullLiteralContext:
                return (true, null);
            case SqlBaseParser.BooleanLiteralContext flag:
                return (true, flag.booleanValue().TRUE() is not null);
            case SqlBaseParser.StringLiteralContext text:
                return (true, StringValue(text.@string()));
            case SqlBaseParser.BinaryLiteralContext binary:
                return (true, TrinoParameterLiterals.Binary(binary.GetText()));
            case SqlBaseParser.NumericLiteralContext numeric:
                return (true, TrinoParameterLiterals.Number(numeric.number() is SqlBaseParser.DoubleLiteralContext, numeric.GetText()));
            case SqlBaseParser.TypeConstructorContext typed:
                var type = typed.identifier() is { } name ? Name(name) : "DOUBLE";
                return (true, TrinoParameterLiterals.Typed(type, StringValue(typed.@string())));
            default:
                return (false, null);
        }
    }

    /// <summary>Collects the parameters and the table names of a statement; names of common table expressions are left alone.</summary>
    private sealed class Walk(TrinoSession session)
    {
        private readonly List<(IToken Start, IReadOnlyList<SqlIdentifier> Parts)> _tables = [];
        private readonly List<(SqlBaseParser.IdentifierContext[] Names, int TableParts, QueryBlock Block)> _qualifiers = [];
        private QueryBlock _block = new(null);
        private SqlBaseParser.QuerySpecificationContext? _specificationOfBlock;

        /// <summary>
        /// One SELECT with its ORDER BY: the relations its FROM names (<c>Table</c> is the full name of a table without an alias, else null) and
        /// the block around it, whose relations a subquery can name as well.
        /// </summary>
        private sealed class QueryBlock(QueryBlock? around)
        {
            public QueryBlock? Around { get; } = around;

            public List<(string Name, string? Table)> Relations { get; } = [];
        }

        public List<(IToken Token, bool IsRowCount)> Placeholders { get; } = [];

        public void Visit(IParseTree node, ImmutableHashSet<string> ctes)
        {
            RuntimeHelpers.EnsureSufficientExecutionStack();
            switch (node)
            {
                case ITerminalNode terminal when terminal.Symbol.Type == SqlBaseLexer.QUESTION_MARK:
                    if (terminal.Parent is SqlBaseParser.RowCountContext or SqlBaseParser.ParameterContext)
                    {
                        Placeholders.Add((terminal.Symbol, terminal.Parent is SqlBaseParser.RowCountContext));
                    }

                    return;
                case SqlBaseParser.AliasedRelationContext { } derived when derived.identifier() is { } alias && derived.relationPrimary() is not SqlBaseParser.TableNameContext:
                    _block.Relations.Add((Name(alias), null));
                    break;
                case SqlBaseParser.TableNameContext table:
                    Add(table.qualifiedName(), (table.Parent as SqlBaseParser.AliasedRelationContext)?.identifier(), ctes);
                    break;
                case SqlBaseParser.TableContext table:
                    Add(table.qualifiedName(), null, ctes);
                    break;
                case SqlBaseParser.DereferenceContext dereference when NamesOf(dereference) is { Length: >= 3 } names:
                    _qualifiers.Add((names, names.Length - 1, _block));
                    return;
                case SqlBaseParser.SelectAllContext all when all.primaryExpression() is SqlBaseParser.DereferenceContext owner && NamesOf(owner) is { } names:
                    _qualifiers.Add((names, names.Length, _block));
                    return;
                case SqlBaseParser.QueryContext query when query.with() is { } with:
                    foreach (var named in with.namedQuery())
                    {
                        var key = SqlIdentifierHelper.FoldIdentifierForScope(named.name.GetText());
                        Visit(named.query(), with.RECURSIVE() is null ? ctes : ctes.Add(key));
                        ctes = ctes.Add(key);
                    }

                    Visit(query.queryNoWith(), ctes);
                    return;
                case SqlBaseParser.QueryNoWithContext query:
                    // the ORDER BY stands outside of the SELECT it belongs to
                    _specificationOfBlock = SpecificationOf(query.queryTerm());
                    VisitBlock(node, ctes);
                    return;
                case SqlBaseParser.QuerySpecificationContext specification when !ReferenceEquals(specification, _specificationOfBlock):
                    VisitBlock(node, ctes);
                    return;
            }

            VisitChildren(node, ctes);
        }

        private void VisitChildren(IParseTree node, ImmutableHashSet<string> ctes)
        {
            for (var i = 0; i < node.ChildCount; i++)
            {
                Visit(node.GetChild(i), ctes);
            }
        }

        private void VisitBlock(IParseTree node, ImmutableHashSet<string> ctes)
        {
            var around = _block;
            _block = new QueryBlock(around);
            VisitChildren(node, ctes);
            _block = around;
        }

        /// <summary>The SELECT of a query that is one, or null for a set operation and a query in parentheses.</summary>
        private static SqlBaseParser.QuerySpecificationContext? SpecificationOf(IParseTree node)
        {
            while (node is not SqlBaseParser.QuerySpecificationContext && node.ChildCount == 1)
            {
                node = node.GetChild(0);
            }

            return node as SqlBaseParser.QuerySpecificationContext;
        }

        /// <summary>The identifiers of a dotted name, or null when the expression holds anything else.</summary>
        private static SqlBaseParser.IdentifierContext[]? NamesOf(SqlBaseParser.DereferenceContext dereference)
        {
            var names = new List<SqlBaseParser.IdentifierContext>();
            SqlBaseParser.PrimaryExpressionContext current = dereference;
            while (current is SqlBaseParser.DereferenceContext part)
            {
                names.Add(part.fieldName);
                current = part.baseExpression;
            }

            if (current is not SqlBaseParser.ColumnReferenceContext first)
            {
                return null;
            }

            names.Add(first.identifier());
            names.Reverse();
            return [.. names];
        }

        private void Add(SqlBaseParser.QualifiedNameContext name, SqlBaseParser.IdentifierContext? alias, ImmutableHashSet<string> ctes)
        {
            var parts = SqlIdentifierHelper.ToQualifiedName(name).Parts;
            var isTable = parts.Count > 1 || !ctes.Contains(SqlIdentifierHelper.FoldIdentifierForScope(parts[0]));
            if (isTable)
            {
                _tables.Add((name.Start, parts));
            }

            _block.Relations.Add((alias is null ? parts[^1].Value : Name(alias), isTable && alias is null ? FullName(parts) : null));
        }

        /// <summary>
        /// Adds the session defaults to the table names and returns the data source of the statement. The catalog is written only when the
        /// statement names another catalog than the session, so column references that repeat a table name keep their meaning.
        /// </summary>
        public string? Qualify(List<(int Index, int Length, string Text)> edits)
        {
            var named = _tables.Where(static t => t.Parts.Count == 3).Select(static t => t.Parts[0].Value).ToList();
            var writeCatalog = named.Exists(c => !string.Equals(c, session.Catalog, StringComparison.OrdinalIgnoreCase)) && named.Count < _tables.Count;
            foreach (var (start, parts) in _tables)
            {
                if (parts.Count == 1 && session.Schema is { } schema)
                {
                    edits.Add((start.StartIndex, 0, (writeCatalog && session.Catalog is { } c ? Quote(c) + "." : string.Empty) + Quote(schema) + "."));
                }
                else if (parts.Count == 1 && writeCatalog)
                {
                    throw new TrinoStatementException("MISSING_SCHEMA_NAME", "Schema must be specified when session schema is not set.");
                }
                else if (parts.Count == 2 && writeCatalog && session.Catalog is { } catalog)
                {
                    edits.Add((start.StartIndex, 0, Quote(catalog) + "."));
                }
            }

            return named.Exists(c => !string.Equals(c, session.Catalog, StringComparison.OrdinalIgnoreCase)) ? null : session.Catalog;
        }

        /// <summary>
        /// Shortens a column that repeats the schema or catalog of its table (<c>dbo.orders.id</c>, the way SQLAlchemy writes it) to
        /// <c>orders.id</c>: a governed table may be a derived table under its last name. The short name must mean the same table where it
        /// stands: when another relation of its query, or of a query between it and the table, has the name too, the statement is refused.
        /// </summary>
        public void ShortenQualifiers(List<(int Index, int Length, string Text)> edits)
        {
            foreach (var (names, tableParts, block) in _qualifiers)
            {
                var qualifier = names.Take(tableParts).Select(Name).ToList();
                if (tableParts < 2)
                {
                    continue;
                }

                var hidden = false;
                for (var current = block; current is not null; current = current.Around)
                {
                    var known = current.Relations.Where(r => string.Equals(r.Name, qualifier[^1], StringComparison.OrdinalIgnoreCase))
                        .Select(static r => r.Table).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    if (!known.Exists(t => t is not null && EndsWith(t, qualifier)))
                    {
                        hidden |= known.Count > 0;
                        continue;
                    }

                    if (hidden || known.Count > 1)
                    {
                        throw new TrinoStatementException(
                            "AMBIGUOUS_NAME", $"The statement has more than one relation called '{qualifier[^1]}'. Use an alias instead of '{string.Join('.', qualifier)}'.");
                    }

                    var start = names[0].Start.StartIndex;
                    edits.Add((start, names[tableParts - 1].Start.StartIndex - start, string.Empty));
                    break;
                }
            }
        }

        private string FullName(IReadOnlyList<SqlIdentifier> parts) =>
            string.Join('\u0001', new[] { parts.Count == 3 ? parts[0].Value : session.Catalog, parts.Count >= 2 ? parts[^2].Value : session.Schema, parts[^1].Value });

        private static bool EndsWith(string fullName, List<string> qualifier) =>
            ('\u0001' + fullName).EndsWith('\u0001' + string.Join('\u0001', qualifier), StringComparison.OrdinalIgnoreCase);

        private static string Quote(string name) => "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}
