namespace Autheris.Tests.Unit.VirtualFilters;

using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>Role and parameter rules of <c>POST virtual-filters/sync/apply</c>, including its <c>?dryRun=true</c> plan mode.</summary>
[Trait("Category", "Security")]
public sealed class VirtualFilterSyncSecurityTests
{
    private static readonly TenantId Tenant = new("tenant_lwe");

    private static HttpContext Ctx(string role, string query)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-SYNC"),
            TenantId = Tenant,
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>([role]),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Test",
            GroupResolutionStatus = Autheris.Domain.Identity.GroupResolutionStatus.Complete
        };
        ctx.Request.QueryString = new QueryString(query);
        ctx.Request.ContentType = "application/json";
        ctx.Request.Body = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(new { path = "governance/access", commit = "c1" }));
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static async Task<int> StatusAsync(IResult result, HttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        return ctx.Response.StatusCode;
    }

    private static (VirtualFilterAdministrationService Service, RecordingRepo Repo) Create()
    {
        var repo = new RecordingRepo();
        return (new VirtualFilterAdministrationService(repo, NullAuditLogRepository.Instance), repo);
    }

    [Fact]
    public async Task FilterAdmin_only_with_dryRun_false_returns_403_without_service_call()
    {
        var (service, repo) = Create();
        var ctx = Ctx("FilterAdmin", "?dryRun=false");

        (await StatusAsync(await VirtualFilterEndpoints.ApplySyncAsync(ctx, service), ctx)).ShouldBe(StatusCodes.Status403Forbidden);

        repo.Loads.ShouldBe(0);
        repo.Applies.ShouldBe(0);
    }

    [Fact]
    public async Task FilterAdmin_only_with_dryRun_true_plans_and_changes_nothing()
    {
        var (service, repo) = Create();
        var ctx = Ctx("FilterAdmin", "?dryRun=true");

        (await StatusAsync(await VirtualFilterEndpoints.ApplySyncAsync(ctx, service), ctx)).ShouldBe(StatusCodes.Status200OK);

        repo.Applies.ShouldBe(0);
    }

    [Fact]
    public async Task DryRun_with_force_returns_400()
    {
        var (service, repo) = Create();
        var ctx = Ctx("FilterAdmin", "?dryRun=true&force=true");

        (await StatusAsync(await VirtualFilterEndpoints.ApplySyncAsync(ctx, service), ctx)).ShouldBe(StatusCodes.Status400BadRequest);

        repo.Loads.ShouldBe(0);
    }

    [Fact]
    public async Task Force_requires_FilterAdmin_on_apply()
    {
        var (service, repo) = Create();
        var ctx = Ctx("FilterSync", "?force=true");

        (await StatusAsync(await VirtualFilterEndpoints.ApplySyncAsync(ctx, service), ctx)).ShouldBe(StatusCodes.Status403Forbidden);

        repo.Loads.ShouldBe(0);
    }

    [Theory]
    [InlineData("?force=yes")]
    [InlineData("?force=1")]
    [InlineData("?force=true&force=true")]
    public async Task Invalid_force_value_returns_400(string query)
    {
        var (service, repo) = Create();
        var ctx = Ctx("FilterSync", query);

        (await StatusAsync(await VirtualFilterEndpoints.ApplySyncAsync(ctx, service), ctx)).ShouldBe(StatusCodes.Status400BadRequest);

        repo.Loads.ShouldBe(0);
        repo.Applies.ShouldBe(0);
    }

    private sealed class RecordingRepo : IVirtualFilterRepository
    {
        public int Loads { get; private set; }

        public int Applies { get; private set; }

        public Task<VirtualFilterSnapshot> LoadSnapshotAsync(CancellationToken ct = default)
        {
            Loads++;
            return Task.FromResult(new VirtualFilterSnapshot(1, [], []));
        }

        public Task<long> GetGenerationAsync(CancellationToken ct = default) => Task.FromResult(1L);

        public Task ApplyAsync(VirtualFilterChangeSet changes, CancellationToken ct = default)
        {
            Applies++;
            return Task.CompletedTask;
        }
    }
}
