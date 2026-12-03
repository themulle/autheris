namespace Autheris.Application.Sql.Materialization;

using System;
using System.Collections.Generic;
using System.Text;
using Antlr4.Runtime;
using Antlr4.Runtime.Tree;
using Autheris.Application.Sql.Policy;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Parsing;

/// <summary>
/// Detects and rewrites explicit table-source references to <c>materialized."&lt;handle&gt;"</c> in WebSQL
/// follow-up queries to the internal sandboxed DuckDB staging table name (<see cref="InternalTableName"/>),
/// ignoring aliases, column qualifiers, string literals, and SQL comments.
/// </summary>
public static class WebSqlMaterializationSqlRewriter
{
    public const string InternalTableName = "_mat_data";

    private readonly record struct CandidateTriple(int StartIndex, int StopIndex, int FirstTokenIndex);

    /// <summary>
    /// Returns <c>true</c> when <paramref name="sql"/> references <c>materialized."&lt;handle&gt;"</c> as a table source.
    /// Throws <see cref="WebSqlPolicyException"/> when more than one distinct materialization handle is referenced.
    /// </summary>
    public static bool TryExtractMaterializationReference(string sql, out string handle, out string rewrittenSql)
    {
        handle = string.Empty;
        rewrittenSql = sql;
        if (string.IsNullOrWhiteSpace(sql))
        {
            return false;
        }

        List<CandidateTriple> origTriples;
        try
        {
            origTriples = FindMaterializedTriples(sql);
        }
        catch (Exception)
        {
            return false;
        }

        if (origTriples.Count == 0)
        {
            return false;
        }

        if (TryParseAndExtract(sql, origTriples, normalizedSql: null, out handle, out rewrittenSql))
        {
            return true;
        }

        if (sql.Contains('@', StringComparison.Ordinal) || sql.Contains("{{", StringComparison.Ordinal))
        {
            string normalized;
            try
            {
                normalized = SqlParameterExtractor.NormalizeForAst(sql);
            }
            catch (Exception)
            {
                return false;
            }

            if (TryParseAndExtract(sql, origTriples, normalized, out handle, out rewrittenSql))
            {
                return true;
            }
        }

        return false;
    }

    private static readonly SqlTokenSecurityOptions MaterializationTokenOptions = new()
    {
        RejectComments = false,
        AllowTrailingStatementTerminator = true,
        RejectDotsInQuotedIdentifiers = false
    };

    private static bool TryParseAndExtract(
        string originalSql,
        List<CandidateTriple> origTriples,
        string? normalizedSql,
        out string handle,
        out string rewrittenSql)
    {
        handle = string.Empty;
        rewrittenSql = originalSql;

        IParseTree tree;
        try
        {
            var target = normalizedSql ?? originalSql;
            (tree, _) = FastSqlEngine.Default.Parse(target.AsMemory(), MaterializationTokenOptions);
        }
        catch (Exception)
        {
            return false;
        }

        var collector = new MaterializedTableListener();
        ParseTreeWalker.Default.Walk(collector, tree);

        if (collector.HasEmptyHandle || collector.Matches.Count == 0)
        {
            return false;
        }

        string firstHandle = collector.Matches[0].Handle;
        for (int i = 1; i < collector.Matches.Count; i++)
        {
            if (!string.Equals(firstHandle, collector.Matches[i].Handle, StringComparison.Ordinal))
            {
                throw new WebSqlPolicyException("A follow-up query may reference only one materialized handle.");
            }
        }

        List<(int StartIndex, int StopIndex)> spans;
        if (normalizedSql is null)
        {
            spans = new List<(int, int)>(collector.Matches.Count);
            foreach (var match in collector.Matches)
            {
                spans.Add((match.StartIndex, match.StopIndex));
            }
        }
        else
        {
            var normTriples = FindMaterializedTriples(normalizedSql);
            if (normTriples.Count != origTriples.Count)
            {
                return false;
            }

            spans = new List<(int, int)>(collector.Matches.Count);
            foreach (var match in collector.Matches)
            {
                int ordinal = normTriples.FindIndex(t => t.FirstTokenIndex == match.FirstTokenIndex);
                if (ordinal < 0)
                {
                    return false;
                }

                spans.Add((origTriples[ordinal].StartIndex, origTriples[ordinal].StopIndex));
            }
        }

        spans.Sort(static (a, b) => a.StartIndex.CompareTo(b.StartIndex));
        var sb = new StringBuilder(originalSql.Length);
        int cursor = 0;
        foreach (var (start, stop) in spans)
        {
            if (start < cursor || stop < start || stop >= originalSql.Length)
            {
                return false;
            }

            if (start > cursor)
            {
                sb.Append(originalSql, cursor, start - cursor);
            }

            sb.Append(InternalTableName);
            cursor = stop + 1;
        }

        if (cursor < originalSql.Length)
        {
            sb.Append(originalSql, cursor, originalSql.Length - cursor);
        }

        handle = firstHandle;
        rewrittenSql = sb.ToString();
        return true;
    }

    private static List<CandidateTriple> FindMaterializedTriples(string sql)
    {
        var lexer = AntlrCacheGenerations.Shared.CreateLexer(new ZeroCopyCaseInsensitiveStream(sql.AsMemory()));
        lexer.RemoveErrorListeners();

        var tokens = new List<IToken>();
        for (IToken tok = lexer.NextToken(); tok.Type != SqlBaseLexer.Eof; tok = lexer.NextToken())
        {
            if (tok.Channel == Lexer.DefaultTokenChannel)
            {
                tokens.Add(tok);
            }
        }

        var triples = new List<CandidateTriple>();
        for (int i = 0; i + 2 < tokens.Count; i++)
        {
            var t0 = tokens[i];
            var t1 = tokens[i + 1];
            var t2 = tokens[i + 2];

            if (IsUnquotedMaterialized(t0) && t1.Text == "." && IsIdentifierCandidate(t2))
            {
                triples.Add(new CandidateTriple(t0.StartIndex, t2.StopIndex, t0.TokenIndex));
            }
        }

        return triples;
    }

    private static bool IsUnquotedMaterialized(IToken token) =>
        token.Type != SqlBaseLexer.QUOTED_IDENTIFIER &&
        token.Type != SqlBaseLexer.BACKQUOTED_IDENTIFIER &&
        token.Type != SqlBaseLexer.STRING &&
        token.Type != SqlBaseLexer.UNICODE_STRING &&
        token.Type != SqlBaseLexer.DOLLAR_STRING &&
        string.Equals(token.Text, "materialized", StringComparison.OrdinalIgnoreCase);

    private static bool IsIdentifierCandidate(IToken token) => token.Type switch
    {
        SqlBaseLexer.STRING or SqlBaseLexer.UNICODE_STRING or SqlBaseLexer.DOLLAR_STRING
            or SqlBaseLexer.BINARY_LITERAL or SqlBaseLexer.Eof => false,
        _ => token.Text != "."
    };

    private sealed class MaterializedTableListener : SqlBaseBaseListener
    {
        public List<(string Handle, int StartIndex, int StopIndex, int FirstTokenIndex)> Matches { get; } = [];

        public bool HasEmptyHandle { get; private set; }

        public override void EnterTableName(SqlBaseParser.TableNameContext context) =>
            Inspect(context.qualifiedName());

        public override void EnterTable(SqlBaseParser.TableContext context) =>
            Inspect(context.qualifiedName());

        public override void EnterTableArgumentTable(SqlBaseParser.TableArgumentTableContext context) =>
            Inspect(context.qualifiedName());

        private void Inspect(SqlBaseParser.QualifiedNameContext? qualifiedName)
        {
            if (qualifiedName is null)
            {
                return;
            }

            var qname = SqlIdentifierHelper.ToQualifiedName(qualifiedName);
            if (qname.Parts.Count != 2 ||
                qname.Parts[0].IsQuoted ||
                !string.Equals(qname.Parts[0].Value, "materialized", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var candidate = qname.Parts[1].Value;
            if (string.IsNullOrWhiteSpace(candidate))
            {
                HasEmptyHandle = true;
                return;
            }

            Matches.Add((
                candidate,
                qualifiedName.Start.StartIndex,
                qualifiedName.Stop.StopIndex,
                qualifiedName.Start.TokenIndex));
        }
    }
}
