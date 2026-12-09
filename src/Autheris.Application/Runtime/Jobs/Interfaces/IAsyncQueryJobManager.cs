namespace Autheris.Application.Runtime.Jobs.Interfaces;

using System;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public interface IAsyncQueryJobManager
{
    Task<AsyncJobDescriptor> SubmitJobAsync(
        AsyncQueryJobRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        Autheris.Domain.Options.DataSources.DataSourceTransportFlags ingress = Autheris.Domain.Options.DataSources.DataSourceTransportFlags.None,
        CancellationToken ct = default);

    Task<AsyncJobDescriptor?> GetJobAsync(
        string jobId,
        TenantId tenantId,
        string userSid,
        CancellationToken ct = default);

    Task<Stream?> GetJobResultStreamAsync(
        string jobId,
        TenantId tenantId,
        ClaimsPrincipal user,
        IAccessDecisionPoint decisionPoint,
        ITableMetadataRepository metadataRepository,
        TrinoSqlEngine.ISqlEngine? sqlEngine = null,
        CancellationToken ct = default);

    /// <summary>The caller's own jobs in the request tenant, newest first (the owner check of <see cref="GetJobAsync"/> applies to each).</summary>
    Task<System.Collections.Generic.IReadOnlyList<AsyncJobDescriptor>> ListOwnJobsAsync(
        TenantId tenantId,
        string userSid,
        CancellationToken ct = default);

    Task<bool> CancelJobAsync(
        string jobId,
        TenantId tenantId,
        string userSid,
        CancellationToken ct = default);

    Task PurgeExpiredJobsAsync(TimeSpan retentionPeriod, CancellationToken ct = default);
}
