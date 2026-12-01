namespace TrinoSqlEngine.Ast.Emit;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <param name="LiteralValue">Only set for <see cref="ParameterOrigin.QueryLiteral"/> (fully determined by the raw SQL that is compared on a hit).</param>
public sealed record SqlSlot(
    string Marker,
    string Name,
    int Ordinal,
    SqlParameterType Type,
    ParameterOrigin Origin,
    string? SourceName,
    object? LiteralValue,
    string? ColumnType = null,
    int? ListIndex = null,
    int? ListCount = null,
    bool ZoneArgument = false,
    bool EscapeLikePattern = false,
    BindFamily? RequiredFamily = null);

/// <summary>
/// Value-free cached compile output (INV-12). It holds the SQL text and slot descriptors; tenant, policy and
/// mask values are rebound from the current request on every hit. It is only created from verified output.
/// </summary>
public sealed record CompiledSqlTemplate(
    string KeyMaterial,
    string Sql,
    ImmutableArray<SqlSlot> Slots,
    TargetSqlDialect Dialect,
    SqlStatementClass StatementClass,
    ImmutableArray<SecurityPredicateId> AppliedPredicates,
    string CompilerVersion,
    ImmutableArray<TableDependency> Dependencies,
    int? ExpectedAffectedRows = null,
    bool HasRecursiveCte = false,
    ImmutableArray<bool> OutputColumnMasks = default,
    bool IsPreBoundedDml = false,
    long? PreBoundedMaxRows = null,
    Ast.Security.PreExecutionRowCheck? PreExecutionRowCheck = null,
    KeysetKeyInfo? KeysetKey = null,
    string? KeysetUnavailable = null)
{
    public static CompiledSqlTemplate From(string keyMaterial, CompiledSql compiled, ImmutableArray<TableDependency> dependencies) =>
        new(
            keyMaterial,
            compiled.Sql,
            ToSlots(compiled.Parameters),
            compiled.Dialect,
            compiled.StatementClass,
            compiled.AppliedPredicates,
            compiled.CompilerVersion,
            dependencies,
            compiled.ExpectedAffectedRows,
            compiled.HasRecursiveCte,
            compiled.OutputColumnMasks,
            compiled.IsPreBoundedDml,
            compiled.PreBoundedMaxRows,
            compiled.PreExecutionRowCheck,
            compiled.KeysetKey,
            compiled.KeysetUnavailable);

    private static ImmutableArray<SqlSlot> ToSlots(ImmutableArray<BoundParameter> parameters)
    {
        var slots = ImmutableArray.CreateBuilder<SqlSlot>(parameters.Length);
        foreach (var p in parameters)
        {
            slots.Add(new SqlSlot(
                p.Marker, p.Name, p.Ordinal, p.Type, p.Origin, p.SourceName,
                p.Origin == ParameterOrigin.QueryLiteral ? p.Value : null, p.ColumnType, p.ListIndex, p.ListCount, p.ZoneArgument, p.EscapeLikePattern, p.RequiredFamily));
        }

        return slots.MoveToImmutable();
    }

    private const string KeysetSourcePrefix = "keyset:";

    private static object KeysetValueFor(SqlSlot slot, ImmutableArray<object?>? keysetValues)
    {
        if (keysetValues is not { IsDefault: false } values
            || slot.SourceName is null
            || !slot.SourceName.StartsWith(KeysetSourcePrefix, StringComparison.Ordinal)
            || !int.TryParse(slot.SourceName.AsSpan(KeysetSourcePrefix.Length), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int index)
            || index >= values.Length)
        {
            throw new System.Security.SecurityException("A KeysetSeek slot requires a server-issued key value.");
        }

        object? value = values[index];
        if (value is null || DbCommandCompiledSqlBinder.InferType(value) != slot.Type)
        {
            throw new System.Security.SecurityException("A keyset value does not match the type of its slot.");
        }

        return value;
    }

    /// <summary>Rebinds the slots with the values of the current request.</summary>
    public CompiledSql Rebind(IReadOnlyDictionary<string, PolicyValue> policyValues, long? pageOffset = null, long maxOffset = 1_000_000, ImmutableArray<object?>? keysetValues = null)
    {
        if (pageOffset.HasValue && (pageOffset.Value < 0 || pageOffset.Value > maxOffset))
        {
            throw new System.Security.SecurityException("Page offset value is outside permitted bounds.");
        }

        bool hasOffsetSlot = false;
        bool hasKeysetSlot = false;
        var parameters = ImmutableArray.CreateBuilder<BoundParameter>(Slots.Length);
        foreach (var slot in Slots)
        {
            object? value = slot.LiteralValue;
            var type = slot.Type;
            if (slot.Origin is ParameterOrigin.PageOffset)
            {
                hasOffsetSlot = true;
                if (!pageOffset.HasValue || pageOffset.Value < 0)
                {
                    throw new System.Security.SecurityException("A PageOffset slot requires a server-issued offset value.");
                }
                value = pageOffset.Value;
            }
            else if (slot.Origin is ParameterOrigin.KeysetSeek)
            {
                hasKeysetSlot = true;
                value = KeysetValueFor(slot, keysetValues);
            }
            else if (slot.Origin is ParameterOrigin.Tenant or ParameterOrigin.Policy or ParameterOrigin.Mask)
            {
                if (slot.SourceName is null || !policyValues.TryGetValue(slot.SourceName, out var current) || current.Type != slot.Type)
                {
                    throw new System.Security.SecurityException("A cached template could not be rebound with the current policy values.");
                }

                value = current.Value;
                if (CompilerHooks.IsDisabled(SecurityControl.CacheRebindPolicyValues))
                {
                    value = slot.LiteralValue;   // mutant: the template keeps the value of the request that created it
                }
                else if (slot.EscapeLikePattern)
                {
                    // SQLE-10: the escaped bind of a LIKE pattern is re-applied on every hit; a non-string value fails closed like on a miss.
                    if (value is not string text)
                    {
                        throw new System.Security.SecurityException("A LIKE pattern parameter must be a string.");
                    }

                    if (!CompilerHooks.IsDisabled(SecurityControl.CacheRebindLikeEscape))
                    {
                        value = LikePatternEscaper.Escape(text);   // mutant (disabled): the raw value is bound
                    }
                }
            }

            parameters.Add(new BoundParameter(slot.Marker, slot.Name, slot.Ordinal, value, type, slot.Origin, slot.SourceName, slot.ColumnType, slot.ListIndex, slot.ListCount, slot.ZoneArgument, slot.EscapeLikePattern, slot.RequiredFamily));
        }

        if (pageOffset.HasValue && !hasOffsetSlot)
        {
            throw new System.Security.SecurityException("A page offset value was supplied for a template without a PageOffset slot.");
        }

        if (keysetValues.HasValue && !hasKeysetSlot)
        {
            throw new System.Security.SecurityException("Keyset values were supplied for a template without KeysetSeek slots.");
        }

        return new CompiledSql(Sql, parameters.ToImmutable(), Dialect, StatementClass, AppliedPredicates, CompilerVersion)
        {
            ExpectedAffectedRows = ExpectedAffectedRows,
            HasRecursiveCte = HasRecursiveCte,
            OutputColumnMasks = OutputColumnMasks.IsDefault ? ImmutableArray<bool>.Empty : OutputColumnMasks,
            IsPreBoundedDml = IsPreBoundedDml,
            PreBoundedMaxRows = PreBoundedMaxRows,
            PreExecutionRowCheck = PreExecutionRowCheck,
            KeysetKey = KeysetKey,
            KeysetUnavailable = KeysetUnavailable,
            PreExecutionPolicyValues = PreExecutionRowCheck is not null
                ? policyValues.ToImmutableDictionary(StringComparer.Ordinal)
                : ImmutableDictionary<string, PolicyValue>.Empty
        };
    }
}

public sealed record CompileCacheStats(long Hits, long Misses, int Entries);

/// <summary>
/// Bounded cache of verified, value-free templates. The key is a SHA-256 of the canonical request; the full key material is
/// stored and compared with ordinal equality on a hit (a hash alone is never an identity for a security decision).
/// </summary>
public sealed class CompiledSqlTemplateCache
{
    private sealed class CacheEntry(CompiledSqlTemplate template, long lastAccessSequence)
    {
        public CompiledSqlTemplate Template { get; } = template;
        public long LastAccessSequence = lastAccessSequence;
    }

    // Measured: about 0.6 KB less per engine construction on the 0.5KB benchmark bucket (G8). A fixed small lock count: the default (one lock object per core) is allocated eagerly for every engine, and the benchmark and
    // short-lived engines pay for it on each construction. Eviction is serialized by _evictionLock anyway.
    private const int ConcurrencyLevel = 4;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, CacheEntry> _entries = new(ConcurrencyLevel, 16, StringComparer.Ordinal);
    private readonly object _evictionLock = new();
    private readonly int _maxEntries;
    private long _hits;
    private long _misses;
    private long _accessClock;

    public CompiledSqlTemplateCache(int maxEntries = 512)
    {
        _maxEntries = maxEntries;
    }

    public CompileCacheStats Stats =>
        new(
            System.Threading.Interlocked.Read(ref _hits),
            System.Threading.Interlocked.Read(ref _misses),
            _entries.Count);

    public static string HashOf(string keyMaterial) => HashOf(keyMaterial.AsSpan());

    /// <summary>
    /// Hash of a key that is still in the (thread-local) builder: the characters are copied into a pooled or stack buffer, so no key string
    /// is allocated on the hit path. The result is identical to <see cref="HashOf(string)"/> of the builder's text.
    /// </summary>
    public static string HashOf(StringBuilder key)
    {
        ArgumentNullException.ThrowIfNull(key);
        int length = key.Length;
        if (length <= 256)
        {
            Span<char> small = stackalloc char[length];
            key.CopyTo(0, small, length);
            return HashOf(small);
        }

        char[] rented = System.Buffers.ArrayPool<char>.Shared.Rent(length);
        try
        {
            key.CopyTo(0, rented.AsSpan(0, length), length);
            return HashOf(rented.AsSpan(0, length));
        }
        finally
        {
            System.Buffers.ArrayPool<char>.Shared.Return(rented, clearArray: true);   // holds the key material (tenant, policy)
        }
    }

    private static string HashOf(ReadOnlySpan<char> keyMaterial)
    {
        // G8: hash from a pooled/stack buffer instead of allocating the UTF-8 bytes of the whole key material.
        int max = Encoding.UTF8.GetMaxByteCount(keyMaterial.Length);
        Span<byte> digest = stackalloc byte[32];
        if (max <= 1024)
        {
            Span<byte> small = stackalloc byte[max];
            int n = Encoding.UTF8.GetBytes(keyMaterial, small);
            SHA256.HashData(small[..n], digest);
        }
        else
        {
            byte[] rented = System.Buffers.ArrayPool<byte>.Shared.Rent(max);
            try
            {
                int n = Encoding.UTF8.GetBytes(keyMaterial, rented);
                SHA256.HashData(rented.AsSpan(0, n), digest);
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(rented, clearArray: true);   // holds the key material (tenant, policy)
            }
        }

        return Convert.ToHexString(digest);
    }

    public bool TryGet(string keyMaterial, out CompiledSqlTemplate? template) =>
        TryGet(keyMaterial, HashOf(keyMaterial), out template);

    public bool TryGet(string keyMaterial, string hash, out CompiledSqlTemplate? template)
    {
        template = Find(keyMaterial, hash);
        return template is not null;
    }

    public CompiledSqlTemplate? Find(string keyMaterial) => Find(keyMaterial, HashOf(keyMaterial));

    /// <summary>Lookup with a hash the caller computed once (<see cref="HashOf"/>); the full key material is still compared on a hit.</summary>
    public CompiledSqlTemplate? Find(string keyMaterial, string hash)
    {
        if (_entries.TryGetValue(hash, out var entry) &&
            string.Equals(entry.Template.KeyMaterial, keyMaterial, StringComparison.Ordinal))
        {
            System.Threading.Interlocked.Exchange(
                ref entry.LastAccessSequence,
                System.Threading.Interlocked.Increment(ref _accessClock));
            return entry.Template;
        }

        return null;
    }

    /// <summary>
    /// Lookup with the key still in the builder and its hash from <see cref="HashOf(StringBuilder)"/>. The full key is compared chunk by chunk, so a
    /// hit never materializes the key string.
    /// </summary>
    public CompiledSqlTemplate? Find(StringBuilder key, string hash)
    {
        if (_entries.TryGetValue(hash, out var entry) && CompileCacheKey.SameText(key, entry.Template.KeyMaterial))
        {
            System.Threading.Interlocked.Exchange(
                ref entry.LastAccessSequence,
                System.Threading.Interlocked.Increment(ref _accessClock));
            return entry.Template;
        }

        return null;
    }

    public void CountHit() => System.Threading.Interlocked.Increment(ref _hits);

    public void CountMiss() => System.Threading.Interlocked.Increment(ref _misses);

    public void Add(CompiledSqlTemplate template) => Add(template, HashOf(template.KeyMaterial));

    public void Add(CompiledSqlTemplate template, string key)
    {
        if (_maxEntries <= 0)
        {
            return;
        }

        long seq = System.Threading.Interlocked.Increment(ref _accessClock);
        _entries[key] = new CacheEntry(template, seq);

        if (_entries.Count <= _maxEntries)
        {
            return;
        }

        lock (_evictionLock)
        {
            while (_entries.Count > _maxEntries)
            {
                string? lruKey = null;
                long lruSequence = long.MaxValue;

                foreach (var kvp in _entries)
                {
                    long entrySeq = System.Threading.Interlocked.Read(ref kvp.Value.LastAccessSequence);
                    if (entrySeq < lruSequence)
                    {
                        lruSequence = entrySeq;
                        lruKey = kvp.Key;
                    }
                }

                if (lruKey is null || !_entries.TryRemove(lruKey, out _))
                {
                    break;
                }
            }
        }
    }

    public IReadOnlyList<CompiledSqlTemplate> Snapshot() =>
        _entries.Values.Select(static e => e.Template).ToList();
}

/// <summary>
/// Canonical serialization of the entire <see cref="CompileRequest"/>. Every property takes part, so a new
/// property can never be forgotten: an unknown property type throws. Providers, catalog and the tenant value are excluded; they
/// are validated per table on a hit (policy shape fingerprints) or rebound (values).
/// </summary>
public static class CompileCacheKey
{
    // CR-ADG-12: reflection and sorting once per type, not on every compile.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<Type, KeyProperty[]> OrderedProperties = new();

    private sealed record KeyProperty(string Name, Func<object, object?> Get);

    private static readonly HashSet<string> ValidatedPerTable = new(StringComparer.Ordinal)
    {
        nameof(GovernancePolicy.RowFilters), nameof(GovernancePolicy.Masks), nameof(GovernancePolicy.Catalog),
        nameof(GovernancePolicy.PerCellColumns)
    };

    public static string Material(CompileRequest request, string rawSql, DialectCapabilities capabilities, int engineMaxQueryLength = 0)
    {
        ArgumentNullException.ThrowIfNull(rawSql);
        var sb = Build(request, rawSql, capabilities, engineMaxQueryLength);
        string material = sb.ToString();
        ReleaseBuilder(sb);
        return material;
    }

    /// <summary>
    /// Builds the key material into the calling thread's builder and returns it (no key string). The builder is only valid until the next
    /// <see cref="Build"/> or <see cref="Material"/> call on the same thread; call <see cref="ReleaseBuilder"/> when done with it.
    /// </summary>
    public static StringBuilder Build(CompileRequest request, ReadOnlySpan<char> rawSql, DialectCapabilities capabilities, int engineMaxQueryLength = 0)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(capabilities);

        var sb = _keyBuilder ??= new StringBuilder(4096);
        sb.Clear();
        if (!CompilerHooks.Current.OmitsCacheKeyField("Versions"))
        {
            sb.Append("v=").Append(CompilerInfo.Version).Append(";cap=").Append(DialectCapabilities.TableVersion).Append(';');
        }

        Write(sb, request, skipValue: false);
        // CR-ADG-41: the engine's input limit is checked while parsing, which a cache hit skips; it is part of the key instead.
        AppendKeysetSeek(sb, request.KeysetSeek);
        sb.Append(";maxq=").Append(engineMaxQueryLength.ToString(CultureInfo.InvariantCulture));
        sb.Append(";sql=").Append(rawSql.Length).Append(':').Append(rawSql);
        return sb;
    }

    /// <summary>The seek part of the key: the issued shape hash and the slot types. The values never enter the key.</summary>
    private static void AppendKeysetSeek(StringBuilder sb, KeysetSeek? seek)
    {
        sb.Append(";ks=");
        if (seek is null)
        {
            sb.Append('-');
            return;
        }

        sb.Append(seek.ShapeHash.Length).Append(':').Append(seek.ShapeHash);
        if (seek.Values.IsDefault)
        {
            sb.Append('!');
            return;
        }

        foreach (var value in seek.Values)
        {
            sb.Append(',');
            if (value is null)
            {
                sb.Append('!');
            }
            else
            {
                sb.Append((int)DbCommandCompiledSqlBinder.InferType(value));
            }
        }
    }

    /// <summary>Drops a builder that a very large statement grew, so the thread does not pin it.</summary>
    public static void ReleaseBuilder(StringBuilder sb)
    {
        if (sb.Capacity > MaxRetainedBuilderCapacity)
        {
            _keyBuilder = null;
        }
    }

    internal static bool SameText(StringBuilder sb, string text)
    {
        if (sb.Length != text.Length)
        {
            return false;
        }

        ReadOnlySpan<char> rest = text;
        foreach (var chunk in sb.GetChunks())
        {
            var span = chunk.Span;
            if (!rest[..span.Length].SequenceEqual(span))
            {
                return false;
            }

            rest = rest[span.Length..];
        }

        return true;
    }

    // One builder per thread: the key is built on every compile, hit or miss.
    [ThreadStatic]
    private static StringBuilder? _keyBuilder;

    private const int MaxRetainedBuilderCapacity = 64 * 1024;

    private static void Write(StringBuilder sb, object? value, bool skipValue)
    {
        switch (value)
        {
            case null:
                sb.Append('~');
                return;
            case string s:
                sb.Append('"').Append(s.Length).Append(':').Append(s).Append('"');
                return;
            case bool flag:
                sb.Append(flag ? "True" : "False");
                return;
            case Enum when Enum.GetUnderlyingType(value.GetType()) == typeof(int):
                // The numeric value distinguishes the members as well as the name did; no string per member.
                sb.Append(Convert.ToInt32(value, CultureInfo.InvariantCulture));
                return;
            case Enum:
                sb.Append(Convert.ToString(value, CultureInfo.InvariantCulture));
                return;
            case TimeSpan ts:
                sb.Append(ts.Ticks.ToString(CultureInfo.InvariantCulture));
                return;
            case IFormattable f when value.GetType().IsPrimitive:
                sb.Append(f.ToString(null, CultureInfo.InvariantCulture));
                return;
            case IReadOnlyCollection<string> { Count: 0 }:
                sb.Append("{}");
                return;
            case IEnumerable<string> strings:
                sb.Append('{');
                foreach (var item in strings.OrderBy(x => x, StringComparer.Ordinal)) Write(sb, item, false);
                sb.Append('}');
                return;
            case TenantBinding tenant:
                // The tenant VALUE is deliberately not part of the key: the template is value-free and rebound per request.
                sb.Append("tenant(").Append(tenant.ParameterName).Append(',').Append(tenant.Type).Append(')');
                return;
            case KeysetCandidate candidate:
                sb.Append("keyset(");
                WriteKeyColumnList(sb, candidate.KeyColumns);
                if (!candidate.AlternateKeys.IsDefaultOrEmpty)
                {
                    sb.Append(";alt=");
                    foreach (var alt in candidate.AlternateKeys)
                    {
                        WriteKeyColumnList(sb, alt);
                    }
                }
                sb.Append(')');
                return;
        }

        var type = value.GetType();
        if (type.Namespace is null || !type.Namespace.StartsWith("TrinoSqlEngine", StringComparison.Ordinal))
        {
            throw new NotSupportedException($"The cache key does not know how to serialize '{type.Name}'.");
        }

        sb.Append(type.Name).Append('(');
        foreach (var property in OrderedProperties.GetOrAdd(type, static t =>
                     t.GetProperties(BindingFlags.Public | BindingFlags.Instance)
                         .Where(p => p.GetIndexParameters().Length == 0)
                         .OrderBy(p => p.Name, StringComparer.Ordinal)
                         .Select(p => new KeyProperty(p.Name, TrinoSqlEngine.Ast.Security.PropertyGetters.Create(p)))
                         .ToArray()))
        {
            if (value is GovernancePolicy && ValidatedPerTable.Contains(property.Name)) continue;
            if (value is CompileRequest && CompilerHooks.Current.OmitsCacheKeyField(property.Name)) continue;
            sb.Append(property.Name).Append('=');
            Write(sb, property.Get(value), false);
            sb.Append(',');
        }

        sb.Append(')');
    }

    private static void WriteKeyColumnList(StringBuilder sb, ImmutableArray<string> columns)
    {
        sb.Append('[');
        if (!columns.IsDefaultOrEmpty)
        {
            foreach (var col in columns)
            {
                Write(sb, col, false);
                sb.Append(',');
            }
        }
        sb.Append(']');
    }
}

/// <summary>
/// <c>HMAC-SHA256(auditKey, CompilerVersion || Dialect || Sql || parameter shape)</c>. The shape is
/// (ordinal, type, origin) only: no values and no value hashes (a hash of a low-entropy value can be brute-forced).
/// </summary>
public static class CompiledSqlDigest
{
    public static string Compute(byte[] auditKey, CompiledSql compiled)
    {
        ArgumentNullException.ThrowIfNull(auditKey);
        ArgumentNullException.ThrowIfNull(compiled);
        var sb = new StringBuilder(compiled.Sql.Length + 64);
        sb.Append(compiled.CompilerVersion).Append('|').Append(compiled.Dialect).Append('|').Append(compiled.Sql).Append('|');
        foreach (var p in compiled.Parameters)
        {
            sb.Append(p.Ordinal.ToString(CultureInfo.InvariantCulture)).Append(':').Append(p.Type).Append(':').Append(p.Origin).Append(';');
        }

        return Convert.ToHexString(HMACSHA256.HashData(auditKey, Encoding.UTF8.GetBytes(sb.ToString())));
    }
}
