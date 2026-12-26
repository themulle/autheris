namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;

/// <summary>
/// The memory that finished statement results may hold until they are fetched or expire. It is separate from the budget of running requests,
/// so a stored result never makes another request fail, and storing one never fails either: other results give way in the order of
/// <see cref="ReleaseOrder"/>. One user keeps at most <c>userShareBytes</c>. The newest result always stays; its size is bounded by the result
/// limit of one statement. Not thread-safe.
/// </summary>
internal sealed class FinishedResultBudget(long capacityBytes, long userShareBytes)
{
    /// <summary>A result is in use until this time after it finished or after its last page was handed out.</summary>
    internal static readonly TimeSpan UseWindow = TimeSpan.FromMinutes(2);

    private readonly Dictionary<string, Held> _held = new(StringComparer.Ordinal);

    private sealed class Held(string owner, long bytes, DateTimeOffset lastUse)
    {
        public string Owner { get; } = owner;
        public long Bytes { get; } = bytes;
        public DateTimeOffset LastUse { get; set; } = lastUse;
        public bool Fetched { get; set; }
        public bool Delivered { get; set; }
    }

    public long HeldBytes => _held.Values.Sum(static r => r.Bytes);

    /// <summary>Adds the newest result and returns the results that give way to it, already taken out of the account.</summary>
    public IReadOnlyList<(string Id, bool Paging)> Add(string id, string owner, long bytes, DateTimeOffset now)
    {
        List<(string Id, bool Paging)> released = [];
        var own = _held.Where(r => r.Value.Owner == owner).ToList();
        Release(own.Sum(static r => r.Value.Bytes) + bytes - userShareBytes, own.Select(static r => r.Key), newOwner: null, now, released);
        Release(HeldBytes + bytes - capacityBytes, _held.Keys, owner, now, released);
        _held[id] = new Held(owner, bytes, now);
        return released;
    }

    /// <summary>The client got a page of the result.</summary>
    public void Fetched(string id, DateTimeOffset now)
    {
        if (_held.TryGetValue(id, out var result))
        {
            result.Fetched = true;
            result.LastUse = now;
        }
    }

    /// <summary>The client got the last page of the result; it is kept for a repeated request only while there is room.</summary>
    public void Delivered(string id)
    {
        if (_held.TryGetValue(id, out var result))
        {
            result.Delivered = true;
        }
    }

    /// <summary>True while a client that fetched at least one page may come back for the next one.</summary>
    public bool IsPaging(string id, DateTimeOffset now) => _held.TryGetValue(id, out var result) && result.Fetched && IsInUse(result, now);

    /// <summary>
    /// The order in which statements give way: those without a result first, then delivered results, then results that are not in use, and last
    /// those in use. When another user needs the room (<paramref name="newOwner"/>), the results of a user who holds more than an equal part of
    /// the memory give way right after the delivered ones. Among equals: the user who holds the most, then what is not in use, then the longest
    /// unused.
    /// </summary>
    public IReadOnlyList<string> ReleaseOrder(IEnumerable<string> ids, DateTimeOffset now, string? newOwner = null)
    {
        var owned = _held.Values.GroupBy(static r => r.Owner).ToDictionary(static g => g.Key, static g => g.Sum(static r => r.Bytes));
        var equalPart = newOwner is null ? long.MaxValue : capacityBytes / owned.Keys.Append(newOwner).Distinct().Count();
        int Rank(Held result) =>
            result.Delivered ? 0
            : result.Owner != newOwner && owned[result.Owner] > equalPart ? 1
            : IsInUse(result, now) ? 3 : 2;
        return [.. ids
            .Select(id => (Id: id, Result: _held.GetValueOrDefault(id)))
            .OrderBy(x => x.Result is null ? -1 : Rank(x.Result))
            .ThenByDescending(x => x.Result is null ? 0 : owned[x.Result.Owner])
            .ThenBy(x => x.Result is not null && IsInUse(x.Result, now))
            .ThenBy(static x => x.Result?.LastUse ?? DateTimeOffset.MinValue)
            .Select(static x => x.Id)];
    }

    public void Remove(string id) => _held.Remove(id);

    private static bool IsInUse(Held result, DateTimeOffset now) => !result.Delivered && now - result.LastUse < UseWindow;

    private void Release(long excess, IEnumerable<string> candidates, string? newOwner, DateTimeOffset now, List<(string Id, bool Paging)> released)
    {
        // The order is taken again after every release: a user stops giving way first as soon as only an equal part is left.
        var left = candidates.ToHashSet(StringComparer.Ordinal);
        while (excess > 0 && left.Count > 0)
        {
            var id = ReleaseOrder(left, now, newOwner)[0];
            released.Add((id, IsPaging(id, now)));
            excess -= _held[id].Bytes;
            _held.Remove(id);
            left.Remove(id);
        }
    }
}
