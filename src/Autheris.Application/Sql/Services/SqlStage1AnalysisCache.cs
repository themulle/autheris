namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.State.Caching;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;

/// <summary>
/// Process-wide cache of the Stage-1 analysis of client SQL statements (registered as a singleton). The analysis is a pure function of
/// the statement text, the token security options and the engine with its limits, so a successful result is shared between requests and
/// DI scopes. Only the policy checks that depend on the caller run again on every request.
/// <para>
/// The key holds every input of the analysis: the engine instance (by reference), the engine limits when it is a <see cref="FastSqlEngine"/>,
/// the token options (by value) and the SHA-256 of the full text. A collision of any part would hand one statement's metadata to another,
/// and that metadata drives the policy decisions. Failures and cancellations are never stored, and texts above
/// <see cref="MaxCachedStatementChars"/> are analysed without being stored, which bounds the memory to the capacity times that size.
/// </para>
/// </summary>
public sealed class SqlStage1AnalysisCache
{
    /// <summary>Maximum number of cached analyses (LRU).</summary>
    public const int DefaultCapacity = 4_096;

    /// <summary>Longest statement text whose analysis is stored.</summary>
    public const int MaxCachedStatementChars = 8_192;

    private readonly BoundedCache<AnalysisKey, SqlQueryMetadata> _entries;

    public SqlStage1AnalysisCache()
        : this(DefaultCapacity)
    {
    }

    internal SqlStage1AnalysisCache(int capacity)
    {
        Capacity = capacity;
        _entries = new BoundedCache<AnalysisKey, SqlQueryMetadata>(capacity, comparer: AnalysisKeyComparer.Instance);
    }

    /// <summary>Maximum number of entries.</summary>
    public int Capacity { get; }

    /// <summary>Current number of entries.</summary>
    public int Count => _entries.Count;

    /// <summary>
    /// The analysis of <paramref name="sql"/> under <paramref name="tokenOptions"/> by <paramref name="engine"/>: from the cache, or from a new
    /// analysis that is stored on success. Engine exceptions propagate unchanged.
    /// </summary>
    public async ValueTask<SqlQueryMetadata> AnalyzeAsync(ISqlEngine engine, string sql, SqlTokenSecurityOptions tokenOptions, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(sql);
        ArgumentNullException.ThrowIfNull(tokenOptions);

        if (sql.Length > MaxCachedStatementChars)
        {
            return await engine.AnalyzeAsync(sql.AsMemory(), tokenOptions, ct).ConfigureAwait(false);
        }

        var key = KeyFor(engine, sql, tokenOptions);
        if (_entries.TryGet(key, out var cached))
        {
            return cached;
        }

        var metadata = await engine.AnalyzeAsync(sql.AsMemory(), tokenOptions, ct).ConfigureAwait(false);
        _entries.Set(key, metadata);
        return metadata;
    }

    private static AnalysisKey KeyFor(ISqlEngine engine, string sql, SqlTokenSecurityOptions tokenOptions)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(MemoryMarshal.AsBytes(sql.AsSpan()), hash);
        var limits = engine is FastSqlEngine fast
            ? new EngineLimits(fast.MaxQueryLength, fast.MaxNestingDepth, fast.MaxParseTreeDepth)
            : default;
        return new AnalysisKey(
            engine,
            limits,
            tokenOptions,
            MemoryMarshal.Read<UInt128>(hash),
            MemoryMarshal.Read<UInt128>(hash[16..]));
    }

    private readonly record struct EngineLimits(int MaxQueryLength, int MaxNestingDepth, int MaxParseTreeDepth);

    private readonly record struct AnalysisKey(
        ISqlEngine Engine,
        EngineLimits Limits,
        SqlTokenSecurityOptions TokenOptions,
        UInt128 TextHashLow,
        UInt128 TextHashHigh);

    /// <summary>The engine compares by reference (a test double may override equality); everything else by value.</summary>
    private sealed class AnalysisKeyComparer : IEqualityComparer<AnalysisKey>
    {
        public static readonly AnalysisKeyComparer Instance = new();

        public bool Equals(AnalysisKey x, AnalysisKey y) =>
            ReferenceEquals(x.Engine, y.Engine)
            && x.Limits == y.Limits
            && x.TextHashLow == y.TextHashLow
            && x.TextHashHigh == y.TextHashHigh
            && x.TokenOptions.Equals(y.TokenOptions);

        public int GetHashCode(AnalysisKey key) =>
            HashCode.Combine(System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(key.Engine), key.TextHashLow, key.Limits);
    }
}
