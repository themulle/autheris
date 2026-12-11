namespace Autheris.Application.Governance.Retention;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

/// <summary>
/// Periodic retention purge of the catalog change feed, the manifest proposals and the terminal consents and consent requests. The retention
/// periods are fixed: a catalog change stays in the feed for <see cref="CatalogChangesRetentionDays"/> days (the newest change of every tenant
/// is always kept; an older cursor receives <c>410 CURSOR_EXPIRED</c>), a manifest proposal is kept for <see cref="ManifestProposalRetentionDays"/>
/// days after its lifetime ended, and a revoked or expired consent and a decided consent request are kept for
/// <see cref="TerminalConsentRetentionDays"/> days after their terminal state (the default data-access audit horizon). Consents are purged
/// before requests, so a request whose consents left in the same cycle follows them. The grant ledger and the consent event feed are never
/// touched. Each table is purged in batches until a batch comes back short; a failure of one table is logged and never stops the other tables
/// or the host. The deletes are idempotent, so concurrent replicas need no lease. Without a SQL governance store the service stays idle.
/// </summary>
public sealed class GovernanceRetentionHostedService : BackgroundService
{
    public const int CatalogChangesRetentionDays = 90;
    public const int ManifestProposalRetentionDays = 90;
    public const int TerminalConsentRetentionDays = 400;
    internal const int BatchSize = 1000;

    /// <summary>Upper bound of batches per table and cycle, so one cycle never runs unbounded.</summary>
    internal const int MaxBatchesPerCycle = 100;

    internal static readonly TimeSpan Interval = TimeSpan.FromHours(6);

    private readonly IGovernanceRetentionStore? _store;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<GovernanceRetentionHostedService> _logger;

    public GovernanceRetentionHostedService(
        IGovernanceRetentionStore? store,
        TimeProvider? timeProvider = null,
        ILogger<GovernanceRetentionHostedService>? logger = null)
    {
        _store = store;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<GovernanceRetentionHostedService>.Instance;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_store is null)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            await RunCycleAsync(stoppingToken).ConfigureAwait(false);
            try
            {
                await Task.Delay(Interval, _timeProvider, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    /// <summary>Runs one purge cycle over all tables; returns the number of deleted rows per table.</summary>
    public async Task<(int CatalogChanges, int ManifestProposals, int Consents, int ConsentRequests)> RunCycleAsync(CancellationToken ct)
    {
        if (_store is null)
        {
            return (0, 0, 0, 0);
        }

        var store = _store;
        var now = _timeProvider.GetUtcNow();
        var catalogCutoff = now.AddDays(-CatalogChangesRetentionDays);
        var proposalCutoff = now.AddDays(-ManifestProposalRetentionDays);
        var catalogChanges = await PurgeTableAsync("catalog changes", (b, token) => store.PurgeCatalogChangesAsync(catalogCutoff, b, token), ct).ConfigureAwait(false);
        var proposals = await PurgeTableAsync("manifest proposals", (b, token) => store.PurgeManifestProposalsAsync(proposalCutoff, b, token), ct).ConfigureAwait(false);
        var consentCutoff = now.AddDays(-TerminalConsentRetentionDays);
        var consents = await PurgeTableAsync("terminal consents", (b, token) => store.PurgeTerminalConsentsAsync(consentCutoff, b, token), ct).ConfigureAwait(false);
        var requests = await PurgeTableAsync("terminal consent requests", (b, token) => store.PurgeTerminalConsentRequestsAsync(consentCutoff, b, token), ct).ConfigureAwait(false);
        return (catalogChanges, proposals, consents, requests);
    }

    private async Task<int> PurgeTableAsync(string table, Func<int, CancellationToken, Task<int>> purge, CancellationToken ct)
    {
        var total = 0;
        try
        {
            for (var batch = 0; batch < MaxBatchesPerCycle && !ct.IsCancellationRequested; batch++)
            {
                var deleted = await purge(BatchSize, ct).ConfigureAwait(false);
                total += deleted;
                if (deleted < BatchSize)
                {
                    break;
                }
            }

            if (total > 0)
            {
                _logger.LogInformation("Governance retention purged {Count} rows of {Table}.", total, table);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // shutdown
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Governance retention purge of {Table} failed; the next cycle retries.", table);
        }

        return total;
    }
}
