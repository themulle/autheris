namespace Autheris.Tests.Unit.TestDoubles;

using System;
using System.Collections.Concurrent;
using System.Threading;
using Antlr4.Runtime;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// Test-only engine decorator that records every <see cref="Analyze(ReadOnlyMemory{char}, SqlTokenSecurityOptions?, CancellationToken)"/>
/// call with its token options, so tests can assert how often a statement is parsed. Analysis is delegated to
/// <paramref name="analyze"/> when given, otherwise to <see cref="FastSqlEngine.Default"/>; every other member delegates to the default engine.
/// </summary>
internal sealed class AnalyzeCountingSqlEngine(
    Func<ReadOnlyMemory<char>, SqlTokenSecurityOptions?, CancellationToken, SqlQueryMetadata>? analyze = null) : ISqlEngine
{
    private readonly Func<ReadOnlyMemory<char>, SqlTokenSecurityOptions?, CancellationToken, SqlQueryMetadata> _analyze =
        analyze ?? ((sql, options, ct) => FastSqlEngine.Default.Analyze(sql, options, ct));

    /// <summary>The token options of each analysis call, in call order.</summary>
    public ConcurrentQueue<SqlTokenSecurityOptions?> Calls { get; } = new();

    public CompiledSql Compile(ReadOnlyMemory<char> sql, CompileRequest request, CancellationToken cancellationToken) =>
        FastSqlEngine.Default.Compile(sql, request, cancellationToken);

    public (SqlBaseParser.SingleStatementContext Tree, CommonTokenStream Tokens) Parse(
        ReadOnlyMemory<char> sql, SqlTokenSecurityOptions? tokenOptions = null, CancellationToken cancellationToken = default) =>
        FastSqlEngine.Default.Parse(sql, tokenOptions, cancellationToken);

    public (SqlBaseParser.StandaloneExpressionContext Tree, CommonTokenStream Tokens) ParseExpression(
        ReadOnlyMemory<char> sql, SqlTokenSecurityOptions? tokenOptions = null, CancellationToken cancellationToken = default) =>
        FastSqlEngine.Default.ParseExpression(sql, tokenOptions, cancellationToken);

    public SqlQueryMetadata Analyze(ReadOnlyMemory<char> sql) => Analyze(sql, null, CancellationToken.None);

    public SqlQueryMetadata Analyze(ReadOnlyMemory<char> sql, SqlTokenSecurityOptions? tokenOptions, CancellationToken cancellationToken = default)
    {
        Calls.Enqueue(tokenOptions);
        return _analyze(sql, tokenOptions, cancellationToken);
    }
}
