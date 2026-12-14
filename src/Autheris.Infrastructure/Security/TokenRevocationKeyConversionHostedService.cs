namespace Autheris.Infrastructure.Security;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Converts the tenant-scoped token revocations written before the single-domain conversion into non-admin revocations at startup, so no
/// revoked token becomes valid again. Startup fails when Redis cannot be read (fail closed): an unconverted revocation would be lost.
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

        var converted = await redis.ConvertLegacyTenantScopedKeysAsync(cancellationToken).ConfigureAwait(false);
        if (converted > 0)
        {
            logger.LogInformation("Converted {Count} legacy tenant-scoped token revocations to non-admin revocations.", converted);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
