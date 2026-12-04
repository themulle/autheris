using System;
using System.Collections.Generic;
using Autheris.Domain.Common;

namespace Autheris.Application.Security;

/// <summary>
/// Request-scoped context carrying the supplied HitL step-up approval ticket (<c>X-Autheris-HitL-Ticket</c>)
/// and tracking tables already satisfied by a consumed ticket within the same logical request scope (#1458).
/// </summary>
public interface IHitLStepUpTicketContext
{
    string? SuppliedTicketId { get; }
    string? OperationSurface { get; }
    string? CanonicalPayload { get; }

    void SetSuppliedTicketId(string? ticketId);
    void BindOperationIfUnbound(string operationSurface, string? canonicalPayload = null);
    bool IsSatisfiedInScope(string tenantId, string requesterSid, TableIdentifier table);
    void MarkSatisfiedInScope(string tenantId, string requesterSid, TableIdentifier table);
}

/// <summary>
/// Default scoped HitL step-up ticket context backed by optional external ticket resolution (such as HTTP headers).
/// </summary>
public sealed class HitLStepUpTicketContext : IHitLStepUpTicketContext
{
    public const string TicketHeaderName = "X-Autheris-HitL-Ticket";

    private readonly Func<string?>? _headerTicketResolver;
    private readonly HashSet<(string TenantId, string RequesterSid, TableIdentifier Table)> _satisfiedInScope = new();
    private string? _explicitTicketId;
    private string? _operationSurface;
    private string? _canonicalPayload;

    public HitLStepUpTicketContext()
    {
    }

    public HitLStepUpTicketContext(Func<string?> headerTicketResolver)
    {
        _headerTicketResolver = headerTicketResolver;
    }

    public string? SuppliedTicketId
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(_explicitTicketId))
            {
                return _explicitTicketId;
            }

            var resolved = _headerTicketResolver?.Invoke();
            return string.IsNullOrWhiteSpace(resolved) ? null : resolved.Trim();
        }
    }

    public string? OperationSurface => _operationSurface;
    public string? CanonicalPayload => _canonicalPayload;

    public void SetSuppliedTicketId(string? ticketId)
    {
        _explicitTicketId = string.IsNullOrWhiteSpace(ticketId) ? null : ticketId.Trim();
    }

    public void BindOperationIfUnbound(string operationSurface, string? canonicalPayload = null)
    {
        if (string.IsNullOrWhiteSpace(operationSurface) || _operationSurface is not null)
        {
            return;
        }

        _operationSurface = operationSurface.Trim();
        _canonicalPayload = string.IsNullOrWhiteSpace(canonicalPayload) ? _operationSurface : canonicalPayload;
    }

    public bool IsSatisfiedInScope(string tenantId, string requesterSid, TableIdentifier table) =>
        _satisfiedInScope.Contains((tenantId, requesterSid, table));

    public void MarkSatisfiedInScope(string tenantId, string requesterSid, TableIdentifier table) =>
        _satisfiedInScope.Add((tenantId, requesterSid, table));
}
