namespace Autheris.Application.Common.Paging;

/// <summary>Bound paging input of a list route: the opaque continuation token and the validated page size.</summary>
/// <param name="Cursor">Opaque continuation token from a previous page, or <see langword="null"/> for the first page.</param>
/// <param name="Limit">Validated page size, always within the limits the route was bound with.</param>
public readonly record struct PageRequest(string? Cursor, int Limit);
