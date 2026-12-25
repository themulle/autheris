namespace Autheris.Application.Sql.Services;

using System.Collections.Generic;
using System.Linq;

/// <summary>
/// The memory that finished statement results may hold until they are fetched or expire. It is separate from the budget of running requests,
/// so a stored result never makes another request fail, and storing one never fails either: older results give way, first those of the same
/// user beyond the share of one user, then the oldest of all. The newest result always stays; its size is bounded by the result limit of
/// one statement. Not thread-safe.
/// </summary>
internal sealed class FinishedResultBudget(long capacityBytes, long userShareBytes)
{
    private readonly List<(string Id, string Owner, long Bytes)> _held = [];

    public long HeldBytes => _held.Sum(static r => r.Bytes);

    /// <summary>Adds the newest result and returns the results that give way to it, already taken out of the account.</summary>
    public IReadOnlyList<string> Add(string id, string owner, long bytes)
    {
        var total = HeldBytes + bytes;
        var ownTotal = _held.Where(r => r.Owner == owner).Sum(static r => r.Bytes) + bytes;
        List<string> evicted = [];
        void Evict(int index)
        {
            var result = _held[index];
            _held.RemoveAt(index);
            evicted.Add(result.Id);
            total -= result.Bytes;
            ownTotal -= result.Owner == owner ? result.Bytes : 0;
        }

        while (ownTotal > userShareBytes && _held.FindIndex(r => r.Owner == owner) is >= 0 and var own)
        {
            Evict(own);
        }

        while (total > capacityBytes && _held.Count > 0)
        {
            Evict(0);
        }

        _held.Add((id, owner, bytes));
        return evicted;
    }

    public void Remove(string id) => _held.RemoveAll(r => r.Id == id);
}
