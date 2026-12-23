namespace Autheris.Application.Policy.Pdp;

using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;

/// <summary>
/// The read-authorization stage the governed SQL channels share (single-source rewriter and cross-source federation): the subject identity
/// rule and the read request to the decision point. The consent-bypass switch is read here, next to the decision point, and not by the
/// channels; every table decision, including the Virtual Filter rules, comes from <see cref="IAccessDecisionPoint"/>.
/// </summary>
public sealed class GovernedReadAuthorizer
{
    private readonly IAccessDecisionPoint _decisionPoint;
    private readonly GatewayOptions _options;

    public GovernedReadAuthorizer(IAccessDecisionPoint decisionPoint, GatewayOptions options)
    {
        _decisionPoint = decisionPoint ?? throw new ArgumentNullException(nameof(decisionPoint));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>
    /// The subject of a governed read. A caller without a user SID is refused (false), unless the consent bypass (a Development/Test switch)
    /// is on; it then reads as the synthetic subject <c>anonymous</c>, and the decision point decides what that subject may see.
    /// </summary>
    public bool TryResolveSubject(ClaimsPrincipal user, out Sid userSid)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (user.GetUserSid() is { } sid)
        {
            userSid = sid;
            return true;
        }

        userSid = new Sid("anonymous");
        return _options.IsConsentBypassed;
    }

    /// <summary>
    /// True when reads can only be decided with the consent services present (they are not consulted under the consent bypass). A channel
    /// constructed without them denies instead (fail closed).
    /// </summary>
    public bool RequiresConsentServices => !_options.IsConsentBypassed;

    /// <summary>The read decision for <paramref name="table"/> on <paramref name="transport"/>.</summary>
    public ValueTask<TableAccessDecision> DecideReadAsync(
        ClaimsPrincipal user,
        IPAddress? clientIp,
        TableMetadata table,
        AccessTransport transport,
        IReadOnlyList<string> columns,
        CancellationToken ct,
        Autheris.Application.Policy.Classification.ColumnPolicyRowPrefetch? columnRows = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(columns);
        var subject = SecurityPrincipalContext.FromPrincipal(user, clientIp: clientIp);
        return _decisionPoint.DecideAsync(new AccessRequest(subject, table, AccessOperation.Read, transport, Columns: columns) { ColumnRowPrefetch = columnRows }, ct);
    }

    /// <summary>The column rows of <paramref name="tables"/> for the read decisions of those tables (one set-based read instead of one per decision).</summary>
    public ValueTask<Autheris.Application.Policy.Classification.ColumnPolicyRowPrefetch?> PrefetchColumnRowsAsync(IReadOnlyList<TableMetadata> tables, CancellationToken ct) =>
        _decisionPoint.PrefetchColumnRowsAsync(tables, ct);

    /// <summary>The read decision for an already-resolved <paramref name="subject"/> on <paramref name="transport"/>.</summary>
    public ValueTask<TableAccessDecision> DecideReadAsync(
        SecurityPrincipalContext subject,
        TableMetadata table,
        AccessTransport transport,
        IReadOnlyList<string>? columns = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(subject);
        ArgumentNullException.ThrowIfNull(table);
        return _decisionPoint.DecideAsync(new AccessRequest(subject, table, AccessOperation.Read, transport, Columns: columns), ct);
    }
}
