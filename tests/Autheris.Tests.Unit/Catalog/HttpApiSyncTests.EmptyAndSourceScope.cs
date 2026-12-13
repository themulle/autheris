namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Sync;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

public sealed partial class HttpApiSyncTests
{
    private const string EmptySchemaOpenApiJson = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Empty Schema API", "version": "1.0.0" },
          "paths": {
            "/v1/items": {
              "post": { "summary": "Write only endpoint" }
            }
          }
        }
        """;

    private static readonly string BillingApiYaml = """
        sourceName: billing
        baseUrl: https://billing.example.com
        auth:
          type: apiKey
          headerName: X-Api-Key
          secretRef: datasource:default:_gitsync:billing:api_key
        """;

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_EmptyCommit_PlanAndApply_RejectedWithNamedReason_UnlessAllowEmptyOrRetire()
    {
        var (service, repo, audit) = CreateHarness();

        // Seed existing Git-managed HTTP API source
        var seed = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ],
            Repository: "org/crm-apis"));
        seed.Count(HttpApiSyncAction.Create).ShouldBe(2);

        // Empty files without allowEmpty/retire -> rejected on both Plan and Apply
        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.PlanAsync(new HttpApiSyncRequest(DefaultCaller(), NextCommit, [])));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.EmptyCommit);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), NextCommit, [])));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.EmptyCommit);

        // Existing tables remain untouched
        repo.Tables.Values.ShouldAllBe(t => t.Table.IsActive);
        audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.HttpApiSyncRejected &&
            e.Decision == "DENY" &&
            e.DetailsJson != null &&
            e.DetailsJson.Contains(HttpApiSyncReasons.EmptyCommit, StringComparison.Ordinal));

        // Explicit allowEmpty: true succeeds as a no-op and preserves active tables
        var allowPlan = await service.PlanAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [],
            AllowEmpty: true));
        allowPlan.Items.ShouldBeEmpty();
        allowPlan.PlanHash.ShouldNotBeNullOrWhiteSpace();

        var allowApply = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [],
            AllowEmpty: true,
            PlanHash: allowPlan.PlanHash));
        allowApply.Applied.ShouldBeTrue();
        allowApply.Items.ShouldBeEmpty();
        repo.Tables.Values.ShouldAllBe(t => t.Table.IsActive);

        // Endpoint also rejects empty commit with HTTP 422 before applying anything
        var emptyPayload = JsonSerializer.Serialize(new { commit = NextCommit, kind = "http_apis", files = Array.Empty<object>() });
        var endpointRejected = await ProductEndpoints.SyncAsync(
            CreateHttpContext(emptyPayload, hasSyncRole: true, readOnly: false),
            service: null,
            httpApiSync: service);
        StatusOf(endpointRejected).ShouldBe(StatusCodes.Status422UnprocessableEntity);
        repo.Tables.Values.ShouldAllBe(t => t.Table.IsActive);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_EmptySchemaSpec_ExistingActiveSourceTables_RejectedUnlessRemoveAllSet()
    {
        var (service, repo, audit) = CreateHarness();

        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ],
            Repository: "org/crm-apis"));
        repo.Tables.Count.ShouldBe(2);

        // Spec with zero GET schemas and without removeAll: true -> rejected with EMPTY_SCHEMA_SPEC
        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.PlanAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                NextCommit,
                [
                    new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                    new HttpApiSyncFile("apis/crm.openapi.json", EmptySchemaOpenApiJson)
                ],
                Repository: "org/crm-apis")));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.EmptySchemaSpec);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                NextCommit,
                [
                    new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                    new HttpApiSyncFile("apis/crm.openapi.json", EmptySchemaOpenApiJson)
                ],
                Repository: "org/crm-apis")));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.EmptySchemaSpec);
        repo.Tables.Values.ShouldAllBe(t => t.Table.IsActive);
        audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.HttpApiSyncRejected &&
            e.DetailsJson != null &&
            e.DetailsJson.Contains(HttpApiSyncReasons.EmptySchemaSpec, StringComparison.Ordinal));

        // Setting removeAll: true in .api.yaml plans explicit deactivation of source's tables
        var removeAllYaml = ValidApiYaml + "\nremoveAll: true\n";
        var removePlan = await service.PlanAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", removeAllYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", EmptySchemaOpenApiJson)
            ],
            Repository: "org/crm-apis"));
        removePlan.Count(HttpApiSyncAction.Deactivate).ShouldBe(2);
        repo.Tables.Values.ShouldAllBe(t => t.Table.IsActive);

        var applied = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", removeAllYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", EmptySchemaOpenApiJson)
            ],
            Repository: "org/crm-apis",
            PlanHash: removePlan.PlanHash));
        applied.Count(HttpApiSyncAction.Deactivate).ShouldBe(2);
        repo.Tables.Values.ShouldAllBe(t => !t.Table.IsActive);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_SourceAndRepositoryScoping_NeverDeactivatesOtherSourceOtherRepoOrLegacyTables()
    {
        var (service, repo, _) = CreateHarness();

        // Seed Source A ("crm") in Repo A
        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ],
            Repository: "org/repo-a"));

        // Seed Source B ("billing") in Repo B
        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/billing.api.yaml", BillingApiYaml),
                new HttpApiSyncFile("apis/billing.openapi.yaml", SampleOpenApiYaml)
            ],
            Repository: "org/repo-b"));

        // Verify ownership metadata persisted cleanly
        var customerMeta = repo.Tables[new TableIdentifier("default", "crm", "customer")];
        customerMeta.Table.SourceMeta![HttpApiSyncService.ApiSourceMetaKey].ShouldBe("crm");
        customerMeta.Table.SourceMeta![HttpApiSyncService.GitRepositoryMetaKey].ShouldBe("org/repo-a");
        var invoiceMeta = repo.Tables[new TableIdentifier("default", "billing", "invoice")];
        invoiceMeta.Table.SourceMeta![HttpApiSyncService.ApiSourceMetaKey].ShouldBe("billing");
        invoiceMeta.Table.SourceMeta![HttpApiSyncService.GitRepositoryMetaKey].ShouldBe("org/repo-b");

        // Seed a legacy Git-managed HTTP table without api_source/git_repository metadata
        var legacyId = new TableIdentifier("default", "legacy", "legacy_endpoint");
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = legacyId,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceType = "http",
                SourceName = "default",
                SchemaName = "legacy",
                TableName = "legacy_endpoint",
                DisplayName = "Legacy Endpoint",
                IsActive = true,
                DataSourceType = DataSourceType.HttpDeclarative,
                DocumentationSource = HttpApiSyncService.ManagedDocumentationSource,
                SourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    [HttpApiSyncService.ManagedByMetaKey] = HttpApiSyncService.ManagedByMetaValue
                }
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "string" }]
        });

        // Commit containing only Source A ("crm") dropping "order" MUST NOT touch Source B ("billing") or legacy table
        var customerOnlySpec = """
            {
              "openapi": "3.0.3",
              "info": { "title": "CRM API", "version": "1.0.0" },
              "paths": { "/v1/customers": { "get": { "summary": "List customers" } } },
              "components": {
                "schemas": {
                  "Customer": { "properties": { "id": { "type": "string" } } }
                }
              }
            }
            """;

        var planA = await service.PlanAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", customerOnlySpec)
            ],
            Repository: "org/repo-a"));
        planA.Items.Where(static i => i.Action == HttpApiSyncAction.Deactivate)
            .Select(static i => $"{i.Schema}.{i.Name}")
            .ShouldBe(["crm.order"]);

        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", customerOnlySpec)
            ],
            Repository: "org/repo-a",
            PlanHash: planA.PlanHash));

        repo.Tables[new TableIdentifier("default", "crm", "order")].Table.IsActive.ShouldBeFalse();
        repo.Tables[new TableIdentifier("default", "crm", "customer")].Table.IsActive.ShouldBeTrue();
        repo.Tables[new TableIdentifier("default", "billing", "invoice")].Table.IsActive.ShouldBeTrue();
        repo.Tables[legacyId].Table.IsActive.ShouldBeTrue();

        // Attempting to push Source A ("billing") from wrong repository ("org/repo-a") reports Drift REPOSITORY_DIFFERS
        var conflictingPlan = await service.PlanAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/billing.api.yaml", BillingApiYaml),
                new HttpApiSyncFile("apis/billing.openapi.yaml", SampleOpenApiYaml)
            ],
            Repository: "org/repo-a"));
        var driftItem = conflictingPlan.Items.ShouldHaveSingleItem();
        driftItem.Action.ShouldBe(HttpApiSyncAction.Drift);
        driftItem.Reason.ShouldBe(HttpApiSyncService.RepositoryDiffersDriftReason);

        // Explicit removeAll targeting another repository is rejected before mutation
        var foreignRemoveEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.PlanAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                NextCommit,
                [
                    new HttpApiSyncFile("apis/billing.api.yaml", BillingApiYaml + "\nremoveAll: true\n"),
                    new HttpApiSyncFile("apis/billing.openapi.yaml", EmptySchemaOpenApiJson)
                ],
                Repository: "org/repo-a")));
        foreignRemoveEx.Reason.ShouldBe(HttpApiSyncReasons.RepositoryMismatch);
        repo.Tables[new TableIdentifier("default", "billing", "invoice")].Table.IsActive.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_ExplicitRetire_AppearsInPlan_AndRequiresMatchingPlanHashOnApply()
    {
        var (service, repo, audit) = CreateHarness();

        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ],
            Repository: "org/repo-a"));
        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/billing.api.yaml", BillingApiYaml),
                new HttpApiSyncFile("apis/billing.openapi.yaml", SampleOpenApiYaml)
            ],
            Repository: "org/repo-b"));

        // Retiring Source A with wrong repository -> rejected with REPOSITORY_MISMATCH
        var wrongRepoEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.PlanAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                NextCommit,
                [],
                Repository: "org/repo-b",
                Retire: ["crm"])));
        wrongRepoEx.Reason.ShouldBe(HttpApiSyncReasons.RepositoryMismatch);

        // Valid plan retiring Source A from Repo A lists both endpoints and returns planHash
        var retirePlan = await service.PlanAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [],
            Repository: "org/repo-a",
            Retire: ["crm"]));
        retirePlan.Applied.ShouldBeFalse();
        retirePlan.PlanHash.ShouldNotBeNullOrWhiteSpace();
        retirePlan.Count(HttpApiSyncAction.Deactivate).ShouldBe(2);
        retirePlan.Items.ShouldAllBe(i => i.SourceName == "crm" && i.Action == HttpApiSyncAction.Deactivate);

        // Missing planHash when deactivations exist -> rejected with PLAN_HASH_REQUIRED
        var missingHashEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                NextCommit,
                [],
                Repository: "org/repo-a",
                Retire: ["crm"])));
        missingHashEx.Reason.ShouldBe(HttpApiSyncReasons.PlanHashRequired);

        // Mismatched planHash -> rejected with PLAN_HASH_MISMATCH, mutates nothing
        var mismatchHashEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                NextCommit,
                [],
                Repository: "org/repo-a",
                Retire: ["crm"],
                PlanHash: new string('a', 64))));
        mismatchHashEx.Reason.ShouldBe(HttpApiSyncReasons.PlanHashMismatch);
        repo.Tables[new TableIdentifier("default", "crm", "customer")].Table.IsActive.ShouldBeTrue();
        repo.Tables[new TableIdentifier("default", "crm", "order")].Table.IsActive.ShouldBeTrue();
        audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.HttpApiSyncRejected &&
            e.DetailsJson != null &&
            e.DetailsJson.Contains(HttpApiSyncReasons.PlanHashMismatch, StringComparison.Ordinal));

        // Exact matching planHash -> succeeds, deactivates CRM only, Billing remains Active
        var retireApplied = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [],
            Repository: "org/repo-a",
            Retire: ["crm"],
            PlanHash: retirePlan.PlanHash));
        retireApplied.Applied.ShouldBeTrue();
        retireApplied.Count(HttpApiSyncAction.Deactivate).ShouldBe(2);
        retireApplied.PlanHash.ShouldBe(retirePlan.PlanHash);
        repo.Tables[new TableIdentifier("default", "crm", "customer")].Table.IsActive.ShouldBeFalse();
        repo.Tables[new TableIdentifier("default", "crm", "order")].Table.IsActive.ShouldBeFalse();
        repo.Tables[new TableIdentifier("default", "billing", "invoice")].Table.IsActive.ShouldBeTrue();
    }
}
