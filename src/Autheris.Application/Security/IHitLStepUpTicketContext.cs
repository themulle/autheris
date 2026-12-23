using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Autheris.Application.Security;

/// <summary>
/// Request-scoped context carrying the supplied HitL step-up approval ticket (<c>X-Autheris-HitL-Ticket</c>)
/// and tracking the approvals (identified by their justification, which binds surface, table and payload) already satisfied by a
/// consumed ticket within the same logical request scope (#1458).
/// </summary>
public interface IHitLStepUpTicketContext
{
    string? SuppliedTicketId { get; }
    string? OperationSurface { get; }
    string? CanonicalPayload { get; }

    void SetSuppliedTicketId(string? ticketId);
    void BindOperationIfUnbound(string operationSurface, string? canonicalPayload = null);

    /// <summary>
    /// Binds the scope to the operation of one tool call, replacing an earlier binding. A scope that carries several tool calls (a
    /// JSON-RPC batch) binds each call to its own surface and payload, so an approval never covers another call.
    /// </summary>
    void BindOperation(string operationSurface, string? canonicalPayload);
    bool IsSatisfiedInScope(string requesterSid, string justification);
    void MarkSatisfiedInScope(string requesterSid, string justification);

    /// <summary>
    /// Enters the per-scope gate that serializes the check, consume and mark sequence of step-up enforcement
    /// so parallel resolvers inside one scope cannot consume or mark the same ticket concurrently.
    /// Dispose the returned handle to leave the gate.
    /// </summary>
    ValueTask<IDisposable> EnterAsync(CancellationToken ct = default);
}

/// <summary>
/// Default scoped HitL step-up ticket context backed by optional external ticket resolution (such as HTTP headers).
/// </summary>
public sealed class HitLStepUpTicketContext : IHitLStepUpTicketContext, IDisposable
{
    public const string TicketHeaderName = "X-Autheris-HitL-Ticket";

    public const int MaxTicketIdLength = 128;

    private readonly Func<string?>? _headerTicketResolver;
    private readonly object _sync = new();
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly HashSet<(string RequesterSid, string Justification)> _satisfiedInScope = new(ScopeKeyComparer.Instance);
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
            lock (_sync)
            {
                if (!string.IsNullOrWhiteSpace(_explicitTicketId))
                {
                    return _explicitTicketId;
                }
            }

            return NormalizeTicketId(_headerTicketResolver?.Invoke());
        }
    }

    public string? OperationSurface
    {
        get { lock (_sync) { return _operationSurface; } }
    }

    public string? CanonicalPayload
    {
        get { lock (_sync) { return _canonicalPayload; } }
    }

    /// <summary>
    /// Returns the trimmed ticket id, or null when the value is empty, longer than <see cref="MaxTicketIdLength"/>
    /// or contains characters outside <c>[A-Za-z0-9._:-]</c>. Such values are treated as an absent header.
    /// </summary>
    public static string? NormalizeTicketId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        if (trimmed.Length > MaxTicketIdLength)
        {
            return null;
        }

        foreach (var c in trimmed)
        {
            var ok = c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '.' or '_' or ':' or '-';
            if (!ok)
            {
                return null;
            }
        }

        return trimmed;
    }

    public void SetSuppliedTicketId(string? ticketId)
    {
        var normalized = NormalizeTicketId(ticketId);
        lock (_sync)
        {
            _explicitTicketId = normalized;
        }
    }

    public void Dispose() => _gate.Dispose();

    /// <summary>
    /// The subject is compared trimmed and ordinal (matching the approval service binding), so that the MCP guardrail (session strings) and the
    /// data services (principal claims) recognize the same request scope.
    /// </summary>
    private sealed class ScopeKeyComparer : IEqualityComparer<(string RequesterSid, string Justification)>
    {
        public static readonly ScopeKeyComparer Instance = new();

        public bool Equals((string RequesterSid, string Justification) x, (string RequesterSid, string Justification) y) =>
            string.Equals(x.RequesterSid?.Trim(), y.RequesterSid?.Trim(), StringComparison.Ordinal) &&
            string.Equals(x.Justification, y.Justification, StringComparison.Ordinal);

        public int GetHashCode((string RequesterSid, string Justification) obj) =>
            HashCode.Combine(
                StringComparer.Ordinal.GetHashCode(obj.RequesterSid?.Trim() ?? string.Empty),
                StringComparer.Ordinal.GetHashCode(obj.Justification ?? string.Empty));
    }

    public async ValueTask<IDisposable> EnterAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        return new GateReleaser(_gate);
    }

    private sealed class GateReleaser(SemaphoreSlim gate) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                gate.Release();
            }
        }
    }

    public void BindOperation(string operationSurface, string? canonicalPayload)
    {
        if (string.IsNullOrWhiteSpace(operationSurface))
        {
            return;
        }

        lock (_sync)
        {
            _operationSurface = operationSurface.Trim();
            _canonicalPayload = string.IsNullOrWhiteSpace(canonicalPayload) ? _operationSurface : canonicalPayload;
        }
    }

    public void BindOperationIfUnbound(string operationSurface, string? canonicalPayload = null)
    {
        if (string.IsNullOrWhiteSpace(operationSurface))
        {
            return;
        }

        lock (_sync)
        {
            if (_operationSurface is not null)
            {
                return;
            }

            _operationSurface = operationSurface.Trim();
            _canonicalPayload = string.IsNullOrWhiteSpace(canonicalPayload) ? _operationSurface : canonicalPayload;
        }
    }

    public bool IsSatisfiedInScope(string requesterSid, string justification)
    {
        lock (_sync)
        {
            return _satisfiedInScope.Contains((requesterSid, justification));
        }
    }

    public void MarkSatisfiedInScope(string requesterSid, string justification)
    {
        lock (_sync)
        {
            _satisfiedInScope.Add((requesterSid, justification));
        }
    }
}
