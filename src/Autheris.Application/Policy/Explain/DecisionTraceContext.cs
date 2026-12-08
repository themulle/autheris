namespace Autheris.Application.Policy.Explain;

using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Who may read which part of a decision trace. <see cref="Self"/> sees no virtual-filter, federated-virtual-filter or hook
/// entry and no source ids; <see cref="Privileged"/> (owner, delegate, approver) sees every entry without source ids;
/// <see cref="Administrator"/> (governance admin, security auditor) also sees source ids.
/// </summary>
public enum DecisionTraceAudience
{
    Self = 0,
    Privileged = 1,
    Administrator = 2
}

#pragma warning disable CA1720 // 'Object' is the agreed member name of the explained table.
/// <summary>Input of one trace build: the decision that enforcement wrote in the same call, never a re-evaluation.</summary>
public sealed record DecisionTraceContext(
    SecurityPrincipalContext Subject,
    TableMetadata Object,
    AccessOperation Operation,
    AccessTransport Transport,
    TableAccessDecision Decision,
    DecisionTraceAudience Audience);
#pragma warning restore CA1720
