using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Application.Runtime.ResourceGroups;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Middleware;

[Trait("Category", "Security")]
public sealed class ResourceGroupMiddlewareTests
{
    private sealed class RecordingResourceGroupManager : IResourceGroupManager
    {
        private sealed class NoopDisposable : IAsyncDisposable
        {
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }

        public List<ResourceGroupTier> AcquiredTiers { get; } = [];

        public ValueTask<ResourceGroupLeaseResult> TryAcquireLeaseAsync(ResourceGroupTier tier, string tenantId, CancellationToken cancellationToken = default)
        {
            AcquiredTiers.Add(tier);
            return ValueTask.FromResult(ResourceGroupLeaseResult.Acquired(tier, new NoopDisposable()));
        }

        public ResourceGroupMetrics GetMetrics() => throw new NotSupportedException();
    }

    private static async Task<int> AcquiredLeasesAsync(string path)
    {
        var manager = new RecordingResourceGroupManager();
        var middleware = new ResourceGroupMiddleware(
            _ => Task.CompletedTask, manager, Options.Create(new GatewayOptions()), NullLogger<ResourceGroupMiddleware>.Instance);
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Get;
        context.Request.Path = path;

        await middleware.InvokeAsync(context);

        return manager.AcquiredTiers.Count;
    }

    [Theory]
    [InlineData("/api/v1/governance/system/metrics", 0)]
    [InlineData("/api/v1/governance/system/health", 0)]
    [InlineData("/api/v1/governance/system/resource-groups", 0)]
    [InlineData("/API/V1/GOVERNANCE/SYSTEM/health", 0)]
    [InlineData("/api/governance/system/metrics", 1)]
    [InlineData("/api/v1/governance/systemx/metrics", 1)]
    [InlineData("/api/v1/governance/plans", 1)]
    [InlineData("/api/v1/system/metrics", 1)]
    public async Task SystemBypass_OnlyV1GovernanceSystem(string path, int expectedLeases)
    {
        // SEC-1624-07: the observability bypass covers the moved system routes only, never the retired prefix or a sibling path.
        (await AcquiredLeasesAsync(path)).ShouldBe(expectedLeases);
    }
}
