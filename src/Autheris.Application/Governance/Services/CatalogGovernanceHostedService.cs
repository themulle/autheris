namespace Autheris.Application.Governance.Services;

using System.Text.Json;
using Autheris.Application.Audit;
using Autheris.Application.Runtime.Hosting;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Records the start of catalog governance in the catalog visibility audit trail once per host start. The write is best effort and never
/// blocks the host.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.PerNode, "Emits a per-node startup audit record when catalog governance initializes.")]
public sealed class CatalogGovernanceHostedService : BackgroundService
{
    private readonly IAuditWriter _audit;
    private readonly ILogger<CatalogGovernanceHostedService> _logger;

    public CatalogGovernanceHostedService(
        IAuditWriter audit,
        ILogger<CatalogGovernanceHostedService> logger)
    {
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await WriteAsync("startup", new { source = "startup" }, cancellationToken).ConfigureAwait(false);
        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) => Task.CompletedTask;

    private async Task WriteAsync(string source, object details, CancellationToken ct)
    {
        try
        {
            await _audit.RecordBestEffortAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.CatalogVisibilityChanged,
                ActorSid = new Sid("S-1-5-18"),
                TargetTable = string.Empty,
                Decision = "ALLOW",
                DetailsJson = JsonSerializer.Serialize(details)
            }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "The catalog governance audit entry for source {Source} could not be written.", source);
        }
    }
}
