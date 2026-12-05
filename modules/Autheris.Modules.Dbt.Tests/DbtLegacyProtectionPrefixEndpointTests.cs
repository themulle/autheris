namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.Dbt;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

public sealed class DbtLegacyProtectionPrefixEndpointTests
{
    private static DefaultHttpContext HttpCtx(string role, string query = "")
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "u-" + role),
            new(ClaimTypes.Role, role),
            new(ClaimTypes.PrimarySid, "S-1-5-21-" + role),
            new("tenant_id", "warehouse")
        };
        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"))
        };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Request.QueryString = new QueryString(query);
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{}"));
        ctx.Response.Body = new MemoryStream();
        ctx.Features.Set(new AuditContext());
        return ctx;
    }

    private static DbtSyncResult ResultWithDeprecations() =>
        new(true, 1, 0, 0, ["dbt table 'warehouse.erp.orders': Legacy protection class '2_internal' is deprecated."])
        {
            DeprecationWarnings =
            [
                "dbt table 'warehouse.erp.orders': Legacy protection class '2_internal' is deprecated and mapped to INTERNAL (canonical 'Internal').",
                "dbt table 'warehouse.erp.orders.secret_col': Legacy protection class '4_secret' is deprecated and mapped to SECRET (canonical 'Secret')."
            ],
            DeprecationWarningsCount = 2,
            DeprecationWarningsTruncated = false
        };

    private static async Task<(int Status, string Body, string Audit, DbtGovernanceImportCaller? Caller)> RunAsync(string role, string query)
    {
        var recording = new RecordingSyncService { NextResult = ResultWithDeprecations() };
        var ctx = HttpCtx(role, query);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.Body.Position = 0;
        var body = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        var audit = JsonSerializer.Serialize(ctx.Features.Get<AuditContext>()!.AdditionalDetails.OrderBy(static kv => kv.Key, StringComparer.Ordinal).ToDictionary(static kv => kv.Key, static kv => kv.Value));
        return (ctx.Response.StatusCode, body, audit, recording.LastCaller);
    }

    [Theory]
    [InlineData("DbtAdmin")]
    [InlineData("GovernanceAdmin")]
    [InlineData("ClusterAdmin")]
    public async Task Endpoint_Sync_ReturnsDeprecationWarnings_AndAuditsTokens_WithoutAnyOption(string role)
    {
        var recording = new RecordingSyncService { NextResult = ResultWithDeprecations() };
        var ctx = HttpCtx(role);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        recording.Calls.ShouldBe(1);

        ctx.Response.Body.Position = 0;
        using var bodyDoc = await JsonDocument.ParseAsync(ctx.Response.Body);
        bodyDoc.RootElement.GetProperty("deprecationWarningsCount").GetInt32().ShouldBe(2);
        bodyDoc.RootElement.GetProperty("deprecationWarnings").GetArrayLength().ShouldBe(2);

        var details = ctx.Features.Get<AuditContext>()!.AdditionalDetails;
        details.Keys.ShouldNotContain("allow_legacy_protection_prefixes");
        details["deprecation_warnings_count"].ShouldBe(2);
        details["deprecation_warnings_truncated"].ShouldBe(false);
        ((string[])details["legacy_protection_tokens"]!).ShouldBe(["2_internal", "4_secret"]);
        details.Keys.ShouldNotContain(k => k.Contains("column", StringComparison.OrdinalIgnoreCase) || k.Contains("secret", StringComparison.OrdinalIgnoreCase));
        details.Values.OfType<string>().ShouldNotContain(v => v.Contains("secret_col", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1468_07_Endpoint_AllowLegacyProtectionPrefixes_IsADeprecatedNoOp_TrueFalseAndAbsentGiveIdenticalResults()
    {
        var absent = await RunAsync("ClusterAdmin", "");
        var explicitTrue = await RunAsync("ClusterAdmin", "?allowLegacyProtectionPrefixes=true");
        var explicitFalse = await RunAsync("ClusterAdmin", "?allowLegacyProtectionPrefixes=false");

        absent.Status.ShouldBe(StatusCodes.Status200OK);
        explicitTrue.Status.ShouldBe(absent.Status);
        explicitFalse.Status.ShouldBe(absent.Status);
        explicitTrue.Body.ShouldBe(absent.Body);
        explicitFalse.Body.ShouldBe(absent.Body);
        explicitTrue.Audit.ShouldBe(absent.Audit);
        explicitFalse.Audit.ShouldBe(absent.Audit);
        explicitTrue.Caller.ShouldNotBeNull();
        explicitTrue.Caller.IsClusterAdmin.ShouldBe(absent.Caller!.IsClusterAdmin);
        explicitFalse.Caller!.RebindOrphaned.ShouldBe(absent.Caller.RebindOrphaned);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("?allowLegacyProtectionPrefixes=maybe")]
    [InlineData("?allowLegacyProtectionPrefixes=1")]
    [InlineData("?allowLegacyProtectionPrefixes=false&allowLegacyProtectionPrefixes=true")]
    public async Task SEC_1468_05_Endpoint_AllowLegacyProtectionPrefixesInvalidBoolean_Returns400AndServiceNotCalled(string query)
    {
        var recording = new RecordingSyncService();
        var ctx = HttpCtx("ClusterAdmin", query);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        recording.Calls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1468_06_Endpoint_AllowLegacyProtectionPrefixesTrue_UnauthorizedRole_Returns403AndServiceNotCalled()
    {
        var recording = new RecordingSyncService();
        var ctx = HttpCtx("Consumer", "?allowLegacyProtectionPrefixes=true");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        recording.Calls.ShouldBe(0);
    }

    private sealed class RecordingSyncService : IDbtMetadataIngestionService
    {
        public int Calls { get; private set; }
        public DbtGovernanceImportCaller? LastCaller { get; private set; }
        public DbtSyncResult NextResult { get; init; } = new(true, 0, 0, 0, []);

        public Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default)
        {
            Calls++;
            LastCaller = caller;
            return Task.FromResult(NextResult);
        }

        public Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
