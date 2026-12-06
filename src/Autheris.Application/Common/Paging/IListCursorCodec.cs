namespace Autheris.Application.Common.Paging;

/// <summary>Issues and verifies the signed, context-bound opaque cursors of list routes.</summary>
public interface IListCursorCodec
{
    /// <summary>Wraps an inner position (a last key or an offset) into a signed cursor bound to <paramref name="binding"/>.</summary>
    string Encode(string position, ListCursorBinding binding);

    /// <summary>
    /// Verifies <paramref name="cursor"/> against <paramref name="binding"/>. Returns <see langword="false"/> for every failure
    /// without telling the callers why; the position is only available after the signature and the binding verified.
    /// </summary>
    bool TryDecode(string? cursor, ListCursorBinding binding, out string position);
}
