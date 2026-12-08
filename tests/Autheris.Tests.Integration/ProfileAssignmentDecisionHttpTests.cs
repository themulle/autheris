namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>The decision route on the real governance store (PostgreSQL) through the full pipeline with header test identities.</summary>
[Trait("Category", "Security")]
public sealed class ProfileAssignmentDecisionHttpTests : IClassFixture<ProfileAssignmentDecisionHttpTests.HostFixture>
{
    private static readonly TenantId TenantA = new("tenant-a");
    private readonly HostFixture _factory;

    public ProfileAssignmentDecisionHttpTests(HostFixture factory) => _factory = factory;

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        protected override void ConfigureHostConfiguration(IConfigurationBuilder config) =>
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("ProfileAssignmentDecisionHttpTests"),
            });
    }

    private HttpClient Client(string tenant, string sid)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", sid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", tenant);
        return client;
    }

    private async Task<(string ProfileId, Guid AssignmentId)> SeedPendingAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IAccessProfileRepository>();
        var profileId = "p-" + Guid.NewGuid().ToString("N")[..8];
        await repo.UpsertProfileAsync(new AccessProfile
        {
            ProfileId = profileId, Name = profileId, TenantId = TenantA, MaskingMode = MaskingPolicyMode.Unmasked, TargetTables = ["sales.public.orders"], CreatedBy = "S-1-5-21-requester"
        });
        var pending = await repo.AssignProfileAsync(TenantA, profileId, new AccessProfileAssignment
        {
            Subject = "AUT-Unmask-" + profileId, SubjectType = AccessProfileSubjectType.Group, CreatedBy = "S-1-5-21-requester", Justification = "mapping"
        });
        return (profileId, pending.Id);
    }

    private static string Route(string profileId, Guid id) => $"/api/v1/governance/access-profiles/{profileId}/assignments/{id}/decision";

    [RequiresContainerRuntimeFact]
    public async Task Decide_Route_TwoTenants_ForeignAssignmentId_Is404_NoStateChange()
    {
        var (profileId, id) = await SeedPendingAsync();
        using var foreign = Client("tenant-b", "S-1-5-21-foreign-admin");

        using var approve = await foreign.PostAsJsonAsync(Route(profileId, id), new { action = "APPROVE" });
        using var reject = await foreign.PostAsJsonAsync(Route(profileId, id), new { action = "REJECT" });

        ((int)approve.StatusCode).ShouldBe(404);
        ((int)reject.StatusCode).ShouldBe(404);
        WithoutRequestIdentity(await approve.Content.ReadAsStringAsync()).ShouldBe(WithoutRequestIdentity(await reject.Content.ReadAsStringAsync()));
        using var scope = _factory.Services.CreateScope();
        var stored = (await scope.ServiceProvider.GetRequiredService<IAccessProfileRepository>().GetProfileAsync(TenantA, profileId))!;
        stored.Assignments.Single().Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    private static string WithoutRequestIdentity(string problemJson) =>
        System.Text.RegularExpressions.Regex.Replace(problemJson, "\"(traceId|correlationId)\"\\s*:\\s*\"[^\"]*\"", "\"$1\":\"-\"");

    [RequiresContainerRuntimeFact]
    public async Task Decide_ConcurrentApproveReject_Http_OneAuditRecord()
    {
        var (profileId, id) = await SeedPendingAsync();
        using var approver = Client("tenant-a", "S-1-5-21-approver-1");
        using var rejecter = Client("tenant-a", "S-1-5-21-approver-2");

        var responses = await Task.WhenAll(
            approver.PostAsJsonAsync(Route(profileId, id), new { action = "APPROVE" }),
            rejecter.PostAsJsonAsync(Route(profileId, id), new { action = "REJECT", reason = "race" }));

        try
        {
            responses.Select(r => (int)r.StatusCode).Order().ShouldBe([200, 409]);
        }
        finally
        {
            foreach (var r in responses)
            {
                r.Dispose();
            }
        }

        using var scope = _factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        await ((GovernanceRepository)services.GetRequiredService<IGovernanceRepository>()).FlushAuditChannelAsync();
        var entries = await services.GetRequiredService<IAuditLogRepository>().GetAuditLogEntriesAsync(limit: 500, tenantId: TenantA);
        var decisions = entries.Where(e => e.DetailsJson != null && e.DetailsJson.Contains(id.ToString(), StringComparison.Ordinal) &&
                                           e.EventType is AuditEventTypes.ConsentApproved or AuditEventTypes.ConsentDenied).ToList();
        decisions.Count.ShouldBe(1, "exactly one decision record, however many requests raced");
        var stored = (await services.GetRequiredService<IAccessProfileRepository>().GetProfileAsync(TenantA, profileId))!.Assignments.Single();
        stored.Status.ShouldNotBe(AccessProfileAssignmentStatus.Pending);
    }

    [RequiresContainerRuntimeTheory]
    [InlineData("APPROVE", AuditEventTypes.ConsentApproved)]
    [InlineData("REJECT", AuditEventTypes.ConsentDenied)]
    public async Task Decide_Http_WritesExactlyOneDecisionRowPerDecision(string action, string expectedType)
    {
        var (profileId, id) = await SeedPendingAsync();
        using var admin = Client("tenant-a", "S-1-5-21-approver-1");

        using var response = await admin.PostAsJsonAsync(Route(profileId, id), new { action });

        ((int)response.StatusCode).ShouldBe(200);
        using var scope = _factory.Services.CreateScope();
        await ((GovernanceRepository)scope.ServiceProvider.GetRequiredService<IGovernanceRepository>()).FlushAuditChannelAsync();
        var entries = await scope.ServiceProvider.GetRequiredService<IAuditLogRepository>().GetAuditLogEntriesAsync(limit: 500, tenantId: TenantA);
        entries.Count(e => e.DetailsJson != null && e.DetailsJson.Contains(id.ToString(), StringComparison.Ordinal) &&
                           e.EventType is AuditEventTypes.ConsentApproved or AuditEventTypes.ConsentDenied)
            .ShouldBe(1);
        entries.Single(e => e.DetailsJson != null && e.DetailsJson.Contains(id.ToString(), StringComparison.Ordinal) &&
                            e.EventType is AuditEventTypes.ConsentApproved or AuditEventTypes.ConsentDenied).EventType.ShouldBe(expectedType);
    }
}
