namespace Autheris.Infrastructure.Security;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Converts the tenant-scoped token revocations written before the single-domain conversion into non-admin revocations at startup, so no
/// revoked token becomes valid again. When Redis cannot be read the gateway starts all the same, and the conversion is repeated with the first
/// token checks: until it is done they fail closed as during any Redis outage (<see cref="RedisTokenRevocationService.IsRevokedAsync"/>).
/// </summary>
public sealed class TokenRevocationKeyConversionHostedService(
    ITokenRevocationService revocationService,
    ILogger<TokenRevocationKeyConversionHostedService> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (revocationService is not RedisTokenRevocationService redis)
        {
            return;
        }

        try
        {
            var converted = await redis.ConvertLegacyTenantScopedKeysAsync(cancellationToken).ConfigureAwait(false);
            if (converted > 0)
            {
                logger.LogInformation("Converted {Count} legacy tenant-scoped token revocations to non-admin revocations.", converted);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            redis.DeferLegacyConversion(ex);
            logger.LogWarning(ex, "The legacy token revocations could not be read; token checks fail closed until Redis is reachable.");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
