namespace Autheris.Application.Policy.Explain;

/// <summary>Decision reason codes the trace contributors read; enforcement appends them next to the artifacts it writes.</summary>
internal static class TraceReasonCodes
{
    internal const string RowFilter = "ROW_FILTER";
    internal const string AccessProfileRowScope = "ACCESS_PROFILE_ROW_SCOPE";
    internal const string AuthorizationHook = "AUTHORIZATION_HOOK";
}
