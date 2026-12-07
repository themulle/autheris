namespace Autheris.Application.Common.Paging;

/// <summary>Why a list cursor was refused. Only ever logged at debug level, never returned to callers.</summary>
public enum ListCursorFailure
{
    None = 0,
    Empty,
    TooLong,
    Format,
    MacMismatch,
    UnknownKey,
    Expired,
    FutureDated,
}
