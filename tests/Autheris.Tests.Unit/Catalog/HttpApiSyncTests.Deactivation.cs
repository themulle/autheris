namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed partial class HttpApiSyncTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_AdminDeactivatedTable_ReportsDriftAndStaysInactive_AcrossPlanAndApply()
    {
        var (service, repo, _) = CreateHarness();
        var files = new[]
        {
            new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
            new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
        };

        await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), ValidCommit, files));

        var customerId = new TableIdentifier("default", "crm", "customer");
        var stored = repo.Tables[customerId];
        repo.Tables[customerId] = stored with
        {
            Table = stored.Table with
            {
                IsActive = false
            }
        };

        var writesBefore = repo.UpsertCount;
        var plan = await service.PlanAsync(new HttpApiSyncRequest(DefaultCaller(), ValidCommit, files));
        var customerPlan = plan.Items.Single(i => i.Name == "customer");
        customerPlan.Action.ShouldBe(HttpApiSyncAction.Drift);
        customerPlan.Reason.ShouldBe(HttpApiSyncService.DeactivatedByAdminDriftReason);
        plan.Items.Single(i => i.Name == "order").Action.ShouldBe(HttpApiSyncAction.Unchanged);

        var applied = await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), NextCommit, files));
        var customerApplied = applied.Items.Single(i => i.Name == "customer");
        customerApplied.Action.ShouldBe(HttpApiSyncAction.Drift);
        customerApplied.Reason.ShouldBe(HttpApiSyncService.DeactivatedByAdminDriftReason);
        repo.UpsertCount.ShouldBe(writesBefore + 1); // only the unchanged order endpoint advances its commit head
        repo.Tables[customerId].Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_SyncDeactivatedTable_ReAddedInGit_IsReactivated_AndClearsMarker()
    {
        var (service, repo, _) = CreateHarness();
        var fullFiles = new[]
        {
            new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
            new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
        };

        await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), ValidCommit, fullFiles));

        var orderId = new TableIdentifier("default", "crm", "order");
        var customerOnlySpec = """
            {
              "openapi": "3.0.3",
              "info": { "title": "CRM API", "version": "1.0.1" },
              "paths": { "/v1/customers": { "get": {} } },
              "components": {
                "schemas": {
                  "Customer": {
                    "description": "CRM customer",
                    "properties": {
                      "id": { "type": "string", "format": "uuid" },
                      "email": { "type": "string", "x-sensitive": true }
                    }
                  }
                }
              }
            }
            """;

        var deactivatePlan = await service.PlanAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", customerOnlySpec)
            ]));

        var deactivated = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", customerOnlySpec)
            ],
            PlanHash: deactivatePlan.PlanHash));
        deactivated.Items.Single(i => i.Name == "order").Action.ShouldBe(HttpApiSyncAction.Deactivate);
        repo.Tables[orderId].Table.IsActive.ShouldBeFalse();
        repo.Tables[orderId].Table.SourceMeta.ShouldNotBeNull();
        repo.Tables[orderId].Table.SourceMeta![HttpApiSyncService.DeactivatedByMetaKey].ShouldBe(HttpApiSyncService.DeactivatedBySyncValue);

        // Re-adding the sync-deactivated endpoint in Git reactivates it and clears the deactivation marker.
        const string reactivateCommit = "ccc3333333333333333333333333333333333333";
        const string adminDeactivateCommit = "ddd4444444444444444444444444444444444444";
        var plan = await service.PlanAsync(new HttpApiSyncRequest(DefaultCaller(), reactivateCommit, fullFiles));
        plan.Items.Single(i => i.Name == "order").Action.ShouldBe(HttpApiSyncAction.Update);

        var reactivated = await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), reactivateCommit, fullFiles));
        reactivated.Items.Single(i => i.Name == "order").Action.ShouldBe(HttpApiSyncAction.Update);
        repo.Tables[orderId].Table.IsActive.ShouldBeTrue();
        (repo.Tables[orderId].Table.SourceMeta?.ContainsKey(HttpApiSyncService.DeactivatedByMetaKey) ?? false).ShouldBeFalse();

        // A subsequent administrative deactivation must report Drift rather than re-activating.
        repo.Tables[orderId] = repo.Tables[orderId] with
        {
            Table = repo.Tables[orderId].Table with { IsActive = false }
        };
        var afterAdminDeactivate = await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), adminDeactivateCommit, fullFiles));
        afterAdminDeactivate.Items.Single(i => i.Name == "order").Action.ShouldBe(HttpApiSyncAction.Drift);
        afterAdminDeactivate.Items.Single(i => i.Name == "order").Reason.ShouldBe(HttpApiSyncService.DeactivatedByAdminDriftReason);
        repo.Tables[orderId].Table.IsActive.ShouldBeFalse();
    }
}
