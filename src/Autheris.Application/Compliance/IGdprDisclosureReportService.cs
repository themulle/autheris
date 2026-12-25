namespace Autheris.Application.Compliance;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public interface IGdprDisclosureReportService
{
    /// <summary>
    /// The table access report: the callers that queried a table through the gateway within the time window. It knows only accesses through
    /// this gateway, so it is not a complete answer to a GDPR Art. 15 request.
    /// </summary>
    Task<GdprDisclosureReport> GetGdprDataDisclosureReportAsync(
        TableIdentifier? table,
        Sid? subjectSid,
        int timeWindowDays = 365,
        CallerSecurityContext? callerContext = null,
        CancellationToken ct = default);
}
