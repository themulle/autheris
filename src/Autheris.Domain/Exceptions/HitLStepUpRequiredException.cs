using Autheris.Domain.Common;

namespace Autheris.Domain.Exceptions;

/// <summary>
/// Raised after ABAC authorization succeeds when a restricted-scope caller reads a step-up restricted resource
/// without a consumed, bound Human-in-the-Loop approval ticket (#1458).
/// </summary>
public sealed class HitLStepUpRequiredException : GatewaySecurityException
{
    public const string Code = "STEP_UP_REQUIRED";
    public const string FixedMessage = "Human-in-the-loop step-up approval is required before reading this resource.";

    public string TicketId { get; }
    public TableIdentifier TargetTable { get; }

    public HitLStepUpRequiredException(string ticketId, TableIdentifier targetTable)
        : base(FixedMessage, Code)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ticketId);
        TicketId = ticketId.Trim();
        TargetTable = targetTable;
    }
}
