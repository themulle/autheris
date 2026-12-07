namespace Autheris.Application.Common.Paging;

/// <summary>Default and maximum page size of a list route. Code constants, not configuration.</summary>
public sealed record PagingLimits(int Default, int Max)
{
    /// <summary>Limits of ordinary list routes.</summary>
    public static PagingLimits Standard { get; } = new(50, 200);

    /// <summary>Limits of change feeds.</summary>
    public static PagingLimits Feed { get; } = new(100, 500);
}
