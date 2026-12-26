namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed partial class HttpApiSyncTests
{
    private const string ValidCommit = "0123456789abcdef";
    private const string NextCommit = "fedcba9876543210";
    private static readonly Sid SyncSid = new("S-1-5-21-1000-SYNC");

    private static readonly string SampleOpenApiJson = """
        {
          "openapi": "3.0.3",
          "info": { "title": "CRM API", "version": "1.0.0" },
          "paths": {
            "/v1/customers": {
              "get": { "summary": "List customers" },
              "post": { "summary": "Create customer" }
            },
            "/v1/orders": {
              "get": { "summary": "List orders" }
            }
          },
          "components": {
            "schemas": {
              "Customer": {
                "description": "CRM customer",
                "properties": {
                  "id": { "type": "string", "format": "uuid" },
                  "email": { "type": "string", "x-sensitive": true }
                }
              },
              "Order": {
                "description": "CRM order",
                "properties": {
                  "id": { "type": "string" },
                  "total": { "type": "number" }
                }
              }
            }
          }
        }
        """;

    private static readonly string SampleOpenApiYaml = """
        openapi: 3.0.3
        info:
          title: Billing API
          version: 1.0.0
        paths:
          /v1/invoices:
            get:
              summary: List invoices
        components:
          schemas:
            Invoice:
              description: Billing invoice
              properties:
                id:
                  type: string
                amount:
                  type: number
        """;

    private static readonly string ValidApiYaml = """
        sourceName: crm
        baseUrl: https://crm.example.com
        auth:
          type: oauth2_client_credentials
          tokenUrl: https://crm.example.com/oauth/token
          clientId: crm-reader
          scope: read:crm
          secretRef: datasource:default:_gitsync:crm:oauth2_secret
        tags:
          - crm
          - external
        defaultPagination:
          strategy: offsetLimit
          pageParamName: offset
          sizeParamName: limit
          defaultPageSize: 50
          maxPages: 10
        """;

    private static HttpApiSyncCaller DefaultCaller() =>
        new(SyncSid, ViaSyncPath: true);

    private static (HttpApiSyncService Service, FakeTableMetadataRepository Repo, FakeAuditWriter Audit) CreateHarness(
        OutboundEgressOptions? egressOptions = null)
    {
        var repo = new FakeTableMetadataRepository();
        var audit = new FakeAuditWriter();
        IOptions<GatewayOptions>? opts = egressOptions is null
            ? null
            : Options.Create(new GatewayOptions { Egress = egressOptions });
        var service = new HttpApiSyncService(repo, audit, opts);
        return (service, repo, audit);
    }

    [Fact]
    public async Task PlanAsync_ValidPairedJsonSpec_ReturnsCreateDiffWithoutMutatingDb()
    {
        var (service, repo, audit) = CreateHarness();
        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]);

        var result = await service.PlanAsync(request);

        result.Applied.ShouldBeFalse();
        result.Commit.ShouldBe(ValidCommit);
        result.Count(HttpApiSyncAction.Create).ShouldBe(2);
        result.Count(HttpApiSyncAction.Update).ShouldBe(0);
        result.Count(HttpApiSyncAction.Deactivate).ShouldBe(0);
        result.Warnings.ShouldContain(w => w.Contains("POST /v1/customers", StringComparison.Ordinal));
        repo.Tables.ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task ApplyAsync_CreatesUpdatesAndIsIdempotent_WithWormAudit()
    {
        var (service, repo, audit) = CreateHarness();
        var files = new[]
        {
            new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
            new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
        };

        var created = await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), ValidCommit, files));
        created.Applied.ShouldBeTrue();
        created.Count(HttpApiSyncAction.Create).ShouldBe(2);
        repo.Tables.Count.ShouldBe(2);

        var customerId = new TableIdentifier("default", "crm", "customer");
        repo.Tables.ShouldContainKey(customerId);
        var customer = repo.Tables[customerId];
        customer.Table.DataSourceType.ShouldBe(DataSourceType.HttpDeclarative);
        customer.Table.IsActive.ShouldBeTrue();
        customer.Table.HttpEndpoint.ShouldNotBeNull();
        customer.Table.HttpEndpoint!.BaseUrl.ShouldBe("https://crm.example.com");
        customer.Table.HttpEndpoint.PathTemplate.ShouldBe("/v1/customers");
        customer.Table.HttpEndpoint.AuthMode.ShouldBe(HttpAuthMode.OAuth2ClientCredentials);
        customer.Table.HttpEndpoint.ApiKeySecretName.ShouldBe("datasource:default:_gitsync:crm:oauth2_secret");
        customer.Table.HttpEndpoint.OAuth2.ShouldNotBeNull();
        customer.Table.HttpEndpoint.OAuth2!.TokenUrl.ShouldBe("https://crm.example.com/oauth/token");
        customer.Table.HttpEndpoint.OAuth2.ClientId.ShouldBe("crm-reader");
        customer.Table.HttpEndpoint.Pagination.ShouldNotBeNull();
        customer.Table.HttpEndpoint.Pagination!.Strategy.ShouldBe(HttpPaginationStrategy.OffsetLimit);
        customer.Table.Tags.ShouldBe(["crm", "external"]);

        // Re-running with identical definitions under a new commit SHA is idempotent (Unchanged, one meta-only commit head write per item).
        var writesBefore = repo.UpsertCount;
        var second = await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), NextCommit, files));
        second.Count(HttpApiSyncAction.Unchanged).ShouldBe(2);
        repo.UpsertCount.ShouldBe(writesBefore + 2);

        // Updating the baseUrl produces Update on both endpoints.
        var updatedYaml = ValidApiYaml
            .Replace("https://crm.example.com", "https://crm-v2.example.com", StringComparison.Ordinal);
        var updated = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", updatedYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]));
        updated.Count(HttpApiSyncAction.Update).ShouldBe(2);
        repo.Tables[customerId].Table.HttpEndpoint!.BaseUrl.ShouldBe("https://crm-v2.example.com");

        audit.Entries.Count(e => e.EventType == AuditEventTypes.HttpApiSyncApplied).ShouldBe(3);
        audit.Entries.Last().ActorSid.ShouldBe(SyncSid);
        audit.Entries.Last().DetailsJson.ShouldContain(NextCommit);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_ApplyAsync_PreservesStoredRequiredFilterColumnGroups_AcrossUpdates()
    {
        var (service, repo, _) = CreateHarness();
        var files = new[]
        {
            new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
            new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
        };

        await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), ValidCommit, files));

        var customerId = new TableIdentifier("default", "crm", "customer");
        repo.Tables[customerId] = repo.Tables[customerId] with
        {
            Table = repo.Tables[customerId].Table with
            {
                RequiredFilterColumnGroups = [["id", "email"]]
            }
        };

        var updatedYaml = ValidApiYaml
            .Replace("https://crm.example.com", "https://crm-v2.example.com", StringComparison.Ordinal);
        var updated = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", updatedYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]));

        updated.Count(HttpApiSyncAction.Update).ShouldBe(2);
        var persisted = repo.Tables[customerId];
        persisted.RequiredFilterColumnGroups.Length.ShouldBe(1);
        persisted.RequiredFilterColumnGroups[0].ShouldBe(["id", "email"]);
    }

    [Fact]
    public async Task ApplyAsync_SupportsOpenApiYamlSpec()
    {
        var (service, repo, _) = CreateHarness();
        var billingYaml = """
            sourceName: billing
            baseUrl: https://billing.example.com
            auth:
              type: apiKey
              name: X-Billing-Key
              secretRef: datasource:default:_gitsync:billing:apikey
            """;

        var result = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/billing.api.yaml", billingYaml),
                new HttpApiSyncFile("apis/billing.openapi.yaml", SampleOpenApiYaml)
            ]));

        result.Count(HttpApiSyncAction.Create).ShouldBe(1);
        var invoiceId = new TableIdentifier("default", "billing", "invoice");
        repo.Tables.ShouldContainKey(invoiceId);
        repo.Tables[invoiceId].Table.HttpEndpoint!.AuthMode.ShouldBe(HttpAuthMode.StaticApiKey);
        repo.Tables[invoiceId].Table.HttpEndpoint!.ApiKeyHeaderName.ShouldBe("X-Billing-Key");
        repo.Tables[invoiceId].Table.HttpEndpoint!.ApiKeySecretName.ShouldBe("datasource:default:_gitsync:billing:apikey");
        repo.Tables[invoiceId].Columns.Select(c => c.ColumnName).ShouldBe(["id", "amount"]);
    }

    [Fact]
    public async Task ApplyAsync_RemovedEndpoint_SoftDeactivatesPreservingHistoryAndMaskingRules()
    {
        var (service, repo, _) = CreateHarness();
        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]));

        // Simulate a governance masking rule attached to the Order table.
        var orderId = new TableIdentifier("default", "crm", "order");
        var originalId = repo.Tables[orderId].Table.Id;
        repo.Tables[orderId] = repo.Tables[orderId] with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["total"] = new MaskingRule { RuleType = "REDACT" }
            }
        };

        // Remove Order from OpenAPI spec.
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

        var plan = await service.PlanAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", customerOnlySpec)
            ]));
        plan.Count(HttpApiSyncAction.Deactivate).ShouldBe(1);
        repo.Tables[orderId].Table.IsActive.ShouldBeTrue();

        var applied = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", customerOnlySpec)
            ],
            PlanHash: plan.PlanHash));

        applied.Count(HttpApiSyncAction.Deactivate).ShouldBe(1);
        repo.Tables.ShouldContainKey(orderId);
        repo.Tables[orderId].Table.IsActive.ShouldBeFalse();
        repo.Tables[orderId].Table.Id.ShouldBe(originalId);
        repo.Tables[orderId].ColumnMaskingRules.ShouldContainKey("total");
    }

    /// <summary>The tables a source had in its former domain belong to the same commit: they end with the move and count for the commit order.</summary>
    [Theory]
    [InlineData("https://git.example/crm.git", false)]
    [InlineData("https://git.example/other.git", true)]
    public async Task ApplyAsync_SourceMovedToAnotherDomain_EndsItsFormerTables(string formerRepository, bool staysActive)
    {
        var (service, repo, _) = CreateHarness();
        HttpApiSyncRequest Commit(string domain, string commit, string repository, DateTimeOffset at) => new(
            DefaultCaller(), commit,
            [new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml.Replace("datasource:default:", $"datasource:{domain}:", StringComparison.Ordinal) + $"\ndomain: {domain}\n"), new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)],
            CommitTimestamp: at, Repository: repository);
        var start = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        await service.ApplyAsync(Commit("acme", ValidCommit, formerRepository, start));

        var move = Commit("emea", NextCommit, "https://git.example/crm.git", start.AddDays(2));
        var plan = await service.PlanAsync(move);
        plan.Count(HttpApiSyncAction.Deactivate).ShouldBe(staysActive ? 0 : 2);
        await service.ApplyAsync(move with { PlanHash = plan.PlanHash });

        repo.Tables[new TableIdentifier("emea", "crm", "order")].Table.IsActive.ShouldBeTrue();
        repo.Tables[new TableIdentifier("acme", "crm", "order")].Table.IsActive.ShouldBe(staysActive);
    }

    [Fact]
    public async Task ApplyAsync_ExistingNonGitManagedTable_ReportsDriftWithoutOverwriting()
    {
        var (service, repo, _) = CreateHarness();
        var customerId = new TableIdentifier("default", "crm", "customer");
        repo.Tables[customerId] = new TableMetadata
        {
            Identifier = customerId,
            Table = new Table
            {
                SourceName = "default",
                SchemaName = "crm",
                TableName = "customer",
                DataSourceType = DataSourceType.HttpDeclarative,
                DocumentationSource = "OpenApi",
                IsActive = true,
                HttpEndpoint = new HttpEndpointDescriptor { BaseUrl = "https://manual.example.com", PathTemplate = "/manual" }
            }
        };

        var result = await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]));

        result.Count(HttpApiSyncAction.Drift).ShouldBe(1);
        result.Count(HttpApiSyncAction.Create).ShouldBe(1);
        repo.Tables[customerId].Table.HttpEndpoint!.BaseUrl.ShouldBe("https://manual.example.com");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_PaginationThatDisablesTheSameHostRule_IsRejected()
    {
        var (service, repo, _) = CreateHarness();
        var yaml = ValidApiYaml.Replace("maxPages: 10", "maxPages: 10\n  enforceSameHost: false", StringComparison.Ordinal);

        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", yaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]);

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request));
        ex.Reason.ShouldBe(HttpApiSyncReasons.FieldInvalid);
        repo.Tables.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("apiKey: sk-live-super-secret")]
    [InlineData("bearerToken: eyJhbGciOiJIUzI1NiJ9.secret")]
    [InlineData("value: raw-inline-secret")]
    [InlineData("clientSecret: oauth2-plaintext-secret")]
    public async Task SEC_PlaintextSecrets_RejectedInPlanAndApply(string secretLine)
    {
        var (service, repo, audit) = CreateHarness();
        var maliciousYaml = $"""
            sourceName: crm
            baseUrl: https://crm.example.com
            auth:
              type: apiKey
              secretRef: datasource:default:_gitsync:crm:key
              {secretLine}
            """;

        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", maliciousYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]);

        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.PlaintextSecretForbidden);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.PlaintextSecretForbidden);

        var secretValue = secretLine.Split(':', 2)[1].Trim();
        repo.Tables.ShouldBeEmpty();
        audit.Entries.Count(e => e.EventType == AuditEventTypes.HttpApiSyncRejected).ShouldBe(2);
        foreach (var entry in audit.Entries)
        {
            entry.DetailsJson.ShouldNotContain(secretValue, Case.Insensitive);
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("", HttpApiSyncReasons.SecretRefRequired)]
    [InlineData("env:CRM_API_KEY", HttpApiSyncReasons.SecretRefInvalid)]
    [InlineData("file:/etc/passwd", HttpApiSyncReasons.SecretRefInvalid)]
    [InlineData("datasource:../etc/passwd", HttpApiSyncReasons.SecretRefInvalid)]
    [InlineData("datasource:Gateway:JwtSigningKey", HttpApiSyncReasons.SecretRefInvalid)]
    [InlineData("datasource:ConnectionStrings:GovernanceDb", HttpApiSyncReasons.SecretRefInvalid)]
    public async Task SEC_SecretRef_OutsideDatasourceNamespaceOrOperatorRoot_Rejected(string secretRef, string expectedReason)
    {
        var (service, repo, _) = CreateHarness();
        var secretLine = string.IsNullOrEmpty(secretRef) ? string.Empty : $"  secretRef: \"{secretRef}\"";
        var yaml = $"""
            sourceName: crm
            baseUrl: https://crm.example.com
            auth:
              type: apiKey
            {secretLine}
            """;

        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", yaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]);

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request));
        ex.Reason.ShouldBe(expectedReason);
        repo.Tables.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("http://127.0.0.1:8080")]
    [InlineData("http://169.254.169.254/latest/meta-data")]
    [InlineData("https://10.0.0.5/api")]
    [InlineData("https://localhost/api")]
    public async Task SEC_EgressPolicy_BlocksLoopbackAndPrivateBaseUrl_InPlanAndApply(string blockedUrl)
    {
        var (service, repo, _) = CreateHarness();
        var yaml = $"""
            sourceName: crm
            baseUrl: {blockedUrl}
            """;

        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", yaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]);

        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.EgressPolicyViolation);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.EgressPolicyViolation);
        repo.Tables.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("http://crm.example.com/oauth/token")]
    [InlineData("https://evil.attacker.example/oauth/token")]
    [InlineData("https://127.0.0.1/oauth/token")]
    public async Task SEC_OAuth2TokenUrlPolicy_BlocksHttpAndUntrustedCrossHost_InPlanAndApply(string badTokenUrl)
    {
        var (service, repo, _) = CreateHarness();
        var yaml = $"""
            sourceName: crm
            baseUrl: https://crm.example.com
            auth:
              type: oauth2_client_credentials
              tokenUrl: {badTokenUrl}
              clientId: crm-reader
              secretRef: datasource:default:_gitsync:crm:oauth2_secret
            """;

        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", yaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]);

        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.OAuth2Invalid);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.OAuth2Invalid);
        repo.Tables.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_YamlUnsafeConstructs_SymlinksAndPathTraversal_Rejected()
    {
        var (service, _, _) = CreateHarness();

        // Symlink rejected
        var symlinkEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.PlanAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                ValidCommit,
                [new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml, IsSymlink: true)])));
        symlinkEx.Reason.ShouldBe(HttpApiSyncReasons.Symlink);

        // Path traversal rejected
        var traversalEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.PlanAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                ValidCommit,
                [new HttpApiSyncFile("../apis/crm.api.yaml", ValidApiYaml)])));
        traversalEx.Reason.ShouldBe(HttpApiSyncReasons.PathInvalid);

        // YAML anchor rejected
        var anchorYaml = """
            sourceName: &a crm
            baseUrl: https://crm.example.com
            """;
        var anchorEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.PlanAsync(new HttpApiSyncRequest(
                DefaultCaller(),
                ValidCommit,
                [
                    new HttpApiSyncFile("apis/crm.api.yaml", anchorYaml),
                    new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
                ])));
        anchorEx.Reason.ShouldBe(HttpApiSyncReasons.YamlUnsafe);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_EndpointHandler_RequiresSyncRole_AndRefusesReadOnlyTokenOnApply()
    {
        var (service, repo, audit) = CreateHarness();
        var payload = JsonSerializer.Serialize(new
        {
            commit = ValidCommit,
            files = new[]
            {
                new { path = "apis/crm.api.yaml", content = ValidApiYaml },
                new { path = "apis/crm.openapi.json", content = SampleOpenApiJson }
            }
        });

        // Non-sync role -> 403
        var noRoleResult = await ProductEndpoints.SyncAsync(
            CreateHttpContext(payload, hasSyncRole: false, readOnly: false, dryRun: true),
            service: null,
            httpApiSync: service);
        StatusOf(noRoleResult).ShouldBe(StatusCodes.Status403Forbidden);

        // Read-only token on apply -> 403
        var readOnlyApply = await ProductEndpoints.SyncAsync(
            CreateHttpContext(payload, hasSyncRole: true, readOnly: true),
            service: null,
            httpApiSync: service);
        StatusOf(readOnlyApply).ShouldBe(StatusCodes.Status403Forbidden);
        repo.Tables.ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();

        // Read-only token on plan -> 200
        var readOnlyPlan = await ProductEndpoints.SyncAsync(
            CreateHttpContext(payload, hasSyncRole: true, readOnly: true, dryRun: true),
            service: null,
            httpApiSync: service);
        StatusOf(readOnlyPlan).ShouldBe(StatusCodes.Status200OK);
        repo.Tables.ShouldBeEmpty();
        var planHash = JsonSerializer.SerializeToElement(((IValueHttpResult)readOnlyPlan).Value!).GetProperty("planHash").GetString();

        var applyPayload = JsonSerializer.Serialize(new
        {
            commit = ValidCommit,
            planHash,
            files = new[]
            {
                new { path = "apis/crm.api.yaml", content = ValidApiYaml },
                new { path = "apis/crm.openapi.json", content = SampleOpenApiJson }
            }
        });

        // Normal sync token on apply -> 200
        var applyOk = await ProductEndpoints.SyncAsync(
            CreateHttpContext(applyPayload, hasSyncRole: true, readOnly: false),
            service: null,
            httpApiSync: service);
        StatusOf(applyOk).ShouldBe(StatusCodes.Status200OK);
        repo.Tables.Count.ShouldBe(2);

        // Plaintext secret payload -> 422 Unprocessable Entity
        var badPayload = JsonSerializer.Serialize(new
        {
            commit = ValidCommit,
            files = new[]
            {
                new { path = "apis/crm.api.yaml", content = "sourceName: crm\nbaseUrl: https://crm.example.com\nauth:\n  type: apiKey\n  apiKey: sk-secret-123\n  secretRef: datasource:default:_gitsync:crm:k" },
                new { path = "apis/crm.openapi.json", content = SampleOpenApiJson }
            }
        });
        var rejected = await ProductEndpoints.SyncAsync(
            CreateHttpContext(badPayload, hasSyncRole: true, readOnly: false),
            service: null,
            httpApiSync: service);
        StatusOf(rejected).ShouldBe(StatusCodes.Status422UnprocessableEntity);
    }

    private static DefaultHttpContext CreateHttpContext(string body, bool hasSyncRole, bool readOnly, bool dryRun = false)
    {
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, SyncSid.Value)], "test");
        if (readOnly)
        {
            TokenAccessScope.MarkReadOnly(identity);
        }

        var context = new DefaultHttpContext { User = new ClaimsPrincipal(identity) };
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = SyncSid,
            GroupSids = new HashSet<Sid>(),
            Roles = hasSyncRole ? new HashSet<string>(["DataProductSync"]) : new HashSet<string>(),
            AuthenticationScheme = "Test"
        };
        if (dryRun)
        {
            context.Request.QueryString = new QueryString("?dryRun=true");
        }

        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Request.ContentType = "application/json";
        return context;
    }

    private static int StatusOf(IResult result) => ((IStatusCodeHttpResult)result).StatusCode ?? 0;

    private sealed class FakeTableMetadataRepository : ITableMetadataRepository
    {
        public Dictionary<TableIdentifier, TableMetadata> Tables { get; } = new();
        public int UpsertCount { get; private set; }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(Tables.TryGetValue(table, out var meta) ? meta : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(Tables.Values.ToList());

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            // The repository merges the write with the stored state inside its write transaction.
            var stored = Autheris.Application.Catalog.Services.CatalogGovernanceRatchet.Merge(metadata, Tables.GetValueOrDefault(metadata.Identifier));
            Tables[metadata.Identifier] = stored;
            UpsertCount++;
            return Task.FromResult(stored);
        }

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);

        public Task FlushCatalogVersionAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class FakeAuditWriter : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }
    }
}
