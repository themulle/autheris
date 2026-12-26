namespace Autheris.Application.Security;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;

/// <summary>
/// Per-request ambient register of the opaque values that the gateway itself minted (or verified by their signature) and that a client must
/// send back unchanged: continuation tokens, cursors, materialization handles, change tokens and step-up tickets. The component that mints a
/// value marks it; the output guardrails open the scope and leave exactly these values alone. A value is recognised by its origin only: a
/// property name or the shape of a text never exempts it, so table data, catalog texts and upstream answers are filtered like before.
/// </summary>
public static class GatewayMintedValues
{
    private const int MinTokenLength = 16;
    private const int MaxTokenLength = 2048;

    private static readonly AsyncLocal<GatewayMintedValueScope?> Ambient = new();

    /// <summary>The scope of the current request or tool call; null when no output guardrail applies.</summary>
    internal static GatewayMintedValueScope? Current => Ambient.Value;

    /// <summary>Opens the scope of one request or tool call. Synchronous on purpose, so it is set in the caller's execution context.</summary>
    public static GatewayMintedValueScope Begin()
    {
        var scope = new GatewayMintedValueScope(Ambient.Value);
        Ambient.Value = scope;

        // The reference a caller gives to the support: the trace id, which is also the correlation id of a request that brings none. It is 32
        // hexadecimal digits by its type, so it carries no text even when it comes from the traceparent header of the client.
        if (Activity.Current is { } activity)
        {
            scope.Add(activity.TraceId.ToHexString());
        }

        return scope;
    }

    /// <summary>
    /// Opens a scope only when the request has none, for a component that stores minted tokens for a later answer: that answer may go through
    /// an output guardrail even though this one does not. Synchronous on purpose, like <see cref="Begin"/>.
    /// </summary>
    public static IDisposable? BeginIfNone() => Ambient.Value is null ? Begin() : null;

    /// <summary>
    /// Marks an opaque value and returns it. Call it only where the gateway creates the value, has verified its signature or reads it from its
    /// own state, never with a value taken from table data, catalog texts, an upstream or an unverified client input. A no-op without a scope.
    /// </summary>
    public static string Mark(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (Ambient.Value is { } scope && IsOpaque(token))
        {
            scope.Add(token);
        }

        return token;
    }

    /// <summary>
    /// Marks a link that the gateway built for the client to follow and returns it. Only its inspection beyond the output budget depends on
    /// this; the PII filter still covers the link, except for the tokens inside that are marked themselves.
    /// </summary>
    public static string MarkLink(string link)
    {
        ArgumentNullException.ThrowIfNull(link);
        Ambient.Value?.AddLink(link);
        return link;
    }

    /// <summary>The marked tokens that occur in <paramref name="text"/> (stored with a response that is replayed later).</summary>
    public static IReadOnlyList<string> TokensIn(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return Ambient.Value is { } scope ? [.. scope.Tokens.Where(t => text.Contains(t, StringComparison.Ordinal))] : [];
    }

    internal static void Restore(GatewayMintedValueScope? previous) => Ambient.Value = previous;

    /// <summary>Token characters only, so a marked value can never carry readable text such as an e-mail address or a sentence.</summary>
    private static bool IsOpaque(string value)
    {
        if (value.Length is < MinTokenLength or > MaxTokenLength)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.' or '|' or '=' or '+' or '/'))
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>The minted values of one request or tool call (see <see cref="GatewayMintedValues"/>).</summary>
public sealed class GatewayMintedValueScope : IDisposable
{
    private readonly ConcurrentDictionary<string, byte> _tokens = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, byte> _links = new(StringComparer.Ordinal);
    private readonly GatewayMintedValueScope? _previous;
    private int _disposed;

    internal GatewayMintedValueScope(GatewayMintedValueScope? previous) => _previous = previous;

    internal IEnumerable<string> Tokens => _tokens.Keys;

    internal void Add(string token)
    {
        // Work that outlives the request keeps this scope in its execution context; nothing is collected for an answer that is already sent.
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _tokens.TryAdd(token, 0);

        // A link carries the token percent-encoded.
        var escaped = Uri.EscapeDataString(token);
        if (!string.Equals(escaped, token, StringComparison.Ordinal))
        {
            _tokens.TryAdd(escaped, 0);
        }
    }

    internal void AddLink(string link)
    {
        if (Volatile.Read(ref _disposed) == 0)
        {
            _links.TryAdd(link, 0);
        }
    }

    internal bool IsToken(ReadOnlySpan<char> value) => _tokens.GetAlternateLookup<ReadOnlySpan<char>>().ContainsKey(value);

    /// <summary>True for a value the client needs to continue: a marked token or link, compared as a whole.</summary>
    internal bool IsReturnValue(string value) => _tokens.ContainsKey(value) || _links.ContainsKey(value);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            GatewayMintedValues.Restore(_previous);
        }
    }
}
