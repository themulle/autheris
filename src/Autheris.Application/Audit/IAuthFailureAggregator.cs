using System.Threading;
using System.Threading.Tasks;

namespace Autheris.Application.Audit;

public interface IAuthFailureAggregator
{
    Task RecordFailureAsync(
        string sourceIp,
        string reasonCode,
        string? principal = null,
        CancellationToken ct = default);

    Task RecordRateLimitAsync(
        string sourceIp,
        string? sid = null,
        CancellationToken ct = default);

    /// <summary>Counts a refused request per actor, <paramref name="path"/>, <paramref name="statusCode"/> and minute; the summary names the number of sources.</summary>
    Task RecordForbiddenAsync(
        AuditLogEntry entry,
        string path,
        int statusCode,
        string? sourceIp,
        CancellationToken ct = default);

    Task FlushAsync(CancellationToken ct = default);
}
