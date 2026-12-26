namespace Autheris.Application.Products;

using System;
using System.Threading;

/// <summary>
/// Tells the channels that a result contains rows of a data product that are older than its load mode allows (the last result, served because
/// the reload failed). The product reader reports, and every channel that returns rows collects around its execution and marks the answer with
/// the load time of the oldest stale product. Collectors nest; an outer one sees what the inner ones see.
/// </summary>
public static class StaleReads
{
    /// <summary>Response header of a stale answer; the value is the UTC load time of its oldest stale rows. Absent on a current answer.</summary>
    public const string HeaderName = "X-Autheris-Stale-As-Of";

    /// <summary>The same as a field of a JSON answer.</summary>
    public const string FieldName = "staleAsOf";

    private static readonly AsyncLocal<Collector?> Current = new();

    /// <summary>Collects the stale reads of the executions that this async flow starts until the collector is disposed.</summary>
    public static Collector Collect() => Current.Value = new Collector(Current.Value);

    /// <summary>The load time of the oldest stale rows this execution read so far; null when all were current or nothing collects.</summary>
    public static DateTimeOffset? AsOf => Current.Value?.AsOf;

    /// <summary>Reports rows loaded at <paramref name="loadedAt"/> as stale: at the read, and again whenever a stored result of that read is returned.</summary>
    public static void Report(DateTimeOffset? loadedAt)
    {
        if (loadedAt is not { } at)
        {
            return;
        }

        for (var collector = Current.Value; collector is not null; collector = collector.Parent)
        {
            collector.Add(at);
        }
    }

    /// <summary>The wire form of a load time.</summary>
    public static string Format(DateTimeOffset loadedAt) => loadedAt.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>
    /// The JSON object with the load time as its first field, so a reader that takes the rows from the top sees it first. Anything but an
    /// object, and a current answer, stays as it is.
    /// </summary>
    public static string Mark(string json, DateTimeOffset? asOf)
    {
        var start = json.AsSpan().TrimStart();
        if (asOf is not { } loadedAt || start.IsEmpty || start[0] != '{')
        {
            return json;
        }

        var rest = start[1..].TrimStart();
        return string.Concat($"{{\"{FieldName}\":\"{Format(loadedAt)}\"", rest is ['}', ..] ? string.Empty : ",", rest);
    }

    public sealed class Collector : IDisposable
    {
        private readonly Lock _gate = new();
        private DateTimeOffset? _asOf;

        internal Collector(Collector? parent) => Parent = parent;

        internal Collector? Parent { get; }

        /// <summary>The load time of the oldest stale product read so far; null when every read was current.</summary>
        public DateTimeOffset? AsOf
        {
            get
            {
                lock (_gate)
                {
                    return _asOf;
                }
            }
        }

        internal void Add(DateTimeOffset loadedAt)
        {
            lock (_gate)
            {
                _asOf = _asOf is { } known && known <= loadedAt ? known : loadedAt;
            }
        }

        public void Dispose()
        {
            if (Current.Value == this)
            {
                Current.Value = Parent;
            }
        }
    }
}
