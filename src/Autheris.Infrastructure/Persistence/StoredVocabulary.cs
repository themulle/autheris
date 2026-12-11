using System.Collections.Frozen;
using Autheris.Domain.Exceptions;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// The persisted spelling of one enum: an explicit (member, stored text) table. The stored text is a schema contract (it matches
/// the column's CHECK constraint) and never derives from the C# member name, so renaming a member cannot change what is written or
/// make existing rows unreadable. Reads are exact (ordinal): an unknown, differently cased or numeric text never maps to a member.
/// </summary>
public sealed class StoredVocabulary<TEnum>
    where TEnum : struct, Enum
{
    private readonly FrozenDictionary<TEnum, string> _toStored;
    private readonly FrozenDictionary<string, TEnum> _fromStored;

    public StoredVocabulary(string column, params (TEnum Member, string Stored)[] entries)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(column);
        ArgumentNullException.ThrowIfNull(entries);
        if (entries.Length == 0)
        {
            throw new ArgumentException("A vocabulary needs at least one entry.", nameof(entries));
        }

        Column = column;
        _toStored = entries.ToFrozenDictionary(static e => e.Member, static e => e.Stored);
        _fromStored = entries.ToFrozenDictionary(static e => e.Stored, static e => e.Member, StringComparer.Ordinal);
        StoredValues = [.. entries.Select(static e => e.Stored)];
    }

    /// <summary>The <c>TABLE.column</c> this vocabulary is bound to (named in the refusal, never the value).</summary>
    public string Column { get; }

    /// <summary>The stored values in declaration order (the CHECK constraint list).</summary>
    public IReadOnlyList<string> StoredValues { get; }

    /// <summary>The members that have a stored spelling.</summary>
    public IEnumerable<TEnum> Members => _toStored.Keys;

    /// <summary>The stored text of <paramref name="member"/>; a member without a spelling is a programming error and throws.</summary>
    public string ToStored(TEnum member) =>
        _toStored.TryGetValue(member, out var stored)
            ? stored
            : throw new ArgumentOutOfRangeException(nameof(member), $"No stored spelling for a member of {typeof(TEnum).Name} in {Column}.");

    /// <summary>Exact lookup of a stored text; false for NULL, unknown, differently cased or numeric text.</summary>
    public bool TryFromStored(string? stored, out TEnum member)
    {
        if (stored is not null && _fromStored.TryGetValue(stored, out member))
        {
            return true;
        }

        member = default;
        return false;
    }

    /// <summary>Maps a stored text or fails closed with <see cref="StoredValueIntegrityException"/> (the value is never echoed).</summary>
    public TEnum FromStored(string? stored) =>
        TryFromStored(stored, out var member) ? member : throw new StoredValueIntegrityException(Column);
}
