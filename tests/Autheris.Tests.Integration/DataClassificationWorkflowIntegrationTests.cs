namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;

public class DataClassificationWorkflowIntegrationTests : IClassFixture<DataClassificationWorkflowIntegrationTests.HostFixture>
{
    // HTTP responses carry the UPPER_SNAKE enum wire format (issue #1627), so the reader uses the gateway converter
    private static readonly JsonSerializerOptions WireJson = Autheris.Api.Serialization.ApiJson.Apply(new JsonSerializerOptions(JsonSerializerDefaults.Web));

    // The tenant comes from the request (X-Tenant-ID for a ClusterAdmin); a tenantId body member is refused (#1781), so the
    // context is sent without its unset TenantId.
    private static readonly JsonSerializerOptions OmitNulls = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };

    private readonly WebApplicationFactory<Program> _factory;

    public DataClassificationWorkflowIntegrationTests(HostFixture factory)
    {
        _factory = factory;
    }

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("DataClassificationWorkflowIntegrationTests"),
                ["Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit"] = "1000",
            });
        }
    }

    private HttpClient CreateClient(Sid? userSid = null, string[]? roles = null)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");

        // The proposal routes act on the request tenant, so a ClusterAdmin (an ADMIN SID without roles) names it (#1816); it is the default tenant.
        client.DefaultRequestHeaders.Add("X-Tenant-ID", DefaultTestTenant.Value);
        if (userSid.HasValue)
        {
            client.DefaultRequestHeaders.Add("X-Test-User-Sid", userSid.Value.Value);
        }
        if (roles != null && roles.Length > 0)
        {
            client.DefaultRequestHeaders.Add("X-Test-Roles", string.Join(",", roles));
        }
        return client;
    }

    [Fact]
    public async Task ClassifyTable_WithPiiColumns_ReturnsDeterministicProposalAndValidWormHash()
    {
        var client = CreateClient(new Sid("S-1-5-21-DATA-STEWARD-1"), ["GovernanceAdmin"]);

        var context = new TableClassificationContext(
            TableIdentifier: new TableIdentifier("sales", "crm", "customer_accounts"),
            Columns:
            [
                new ColumnMetadataContext("account_id", "BIGINT"),
                new ColumnMetadataContext("email_address", "VARCHAR(255)"),
                new ColumnMetadataContext("iban_code", "VARCHAR(34)"),
                new ColumnMetadataContext("credit_card_no", "VARCHAR(20)"),
                new ColumnMetadataContext("notes", "TEXT")
            ],
            ExistingDataOwnerSid: "S-1-5-21-DATA-OWNER-ALICE");

        // 1. Post classification proposal
        var response = await client.PostAsJsonAsync("/api/v1/governance/classification/classify-table", context, OmitNulls);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);

        var proposal = await response.Content.ReadFromJsonAsync<TableClassificationProposal>(WireJson);
        proposal.ShouldNotBeNull();
        proposal.TableIdentifier.TableName.ShouldBe("customer_accounts");
        proposal.DataOwnerSid.ShouldBe("S-1-5-21-DATA-OWNER-ALICE");
        proposal.Columns.Count.ShouldBe(5);

        // Verify deterministic PII pattern detection, protection class mapping & mask categories
        var emailCol = proposal.Columns.FirstOrDefault(c => c.ColumnName == "email_address");
        emailCol.ShouldNotBeNull();
        emailCol.DetectedPiiCategoryKey.ShouldBe("EMAIL");
        emailCol.ProposedSensitivityKey.ShouldBe("L2_INTERNAL");
        emailCol.ProposedSensitivityRank.ShouldBe(2);
        emailCol.ProposedProtectionClass.ShouldBe(ProtectionClass.Internal);
        emailCol.ProposedMaskCategory.ShouldBe(ClassificationScopes.PiiCode);
        emailCol.ProposedMaskingRule.ShouldBe("EMAIL_DOMAIN_RETAIN");

        var ibanCol = proposal.Columns.FirstOrDefault(c => c.ColumnName == "iban_code");
        ibanCol.ShouldNotBeNull();
        ibanCol.DetectedPiiCategoryKey.ShouldBe("IBAN");
        ibanCol.ProposedSensitivityKey.ShouldBe("L3_CONFIDENTIAL");
        ibanCol.ProposedSensitivityRank.ShouldBe(3);
        ibanCol.ProposedProtectionClass.ShouldBe(ProtectionClass.Confidential);
        ibanCol.ProposedMaskCategory.ShouldBe(ClassificationScopes.FinancialCode);
        ibanCol.ProposedMaskingRule.ShouldBe("IBAN_STANDARD_4_4");

        var ccCol = proposal.Columns.FirstOrDefault(c => c.ColumnName == "credit_card_no");
        ccCol.ShouldNotBeNull();
        ccCol.DetectedPiiCategoryKey.ShouldBe("CREDIT_CARD");
        ccCol.ProposedSensitivityKey.ShouldBe("L4_STRICTLY_CONFIDENTIAL");
        ccCol.ProposedSensitivityRank.ShouldBe(4);
        ccCol.ProposedProtectionClass.ShouldBe(ProtectionClass.Secret);
        ccCol.ProposedMaskCategory.ShouldBe(ClassificationScopes.FinancialCode);
        ccCol.ProposedMaskingRule.ShouldBe("CREDIT_CARD_LAST_4");

        // 2. Verify WORM configuration hash endpoint
        var hashResponse = await client.GetAsync("/api/v1/governance/classification/config-hash");
        hashResponse.StatusCode.ShouldBe(HttpStatusCode.OK);

        using var doc = JsonDocument.Parse(await hashResponse.Content.ReadAsStringAsync());
        var currentHash = doc.RootElement.GetProperty("currentConfigHash").GetString();
        currentHash.ShouldNotBeNullOrWhiteSpace();
        currentHash.Length.ShouldBe(64); // SHA-256 hex string length
    }

    [Fact]
    public async Task ClassifyTable_LowRiskColumns_TriggersZeroTouchAutoApproval()
    {
        using var leanMeshFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Gateway:Classification:Workflow:ActiveProfile", "LEAN_DATA_MESH");
        });

        var client = leanMeshFactory.CreateClient();
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-DATA-STEWARD-2");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");

        var context = new TableClassificationContext(
            TableIdentifier: new TableIdentifier("reference", "geo", "country_codes"),
            Columns:
            [
                new ColumnMetadataContext("country_iso", "CHAR(2)"),
                new ColumnMetadataContext("country_name", "VARCHAR(100)"),
                new ColumnMetadataContext("dialing_code", "VARCHAR(10)")
            ],
            ExistingDataOwnerSid: "S-1-5-21-DATA-OWNER-BOB");

        var response = await client.PostAsJsonAsync("/api/v1/governance/classification/classify-table", context, OmitNulls);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);

        var proposal = await response.Content.ReadFromJsonAsync<TableClassificationProposal>(WireJson);
        proposal.ShouldNotBeNull();
        // Zero-touch in LEAN_DATA_MESH profile should automatically transition low-risk public/internal data
        proposal.Status.ShouldBe("CLASSIFIED");
    }

    private static readonly TenantId DefaultTestTenant = new("default");

    private async Task<TableClassificationProposal> SeedProposalAsync(string? ownerSid, int rank, string status = "PENDING_OWNER_REVIEW", TenantId? tenantId = null)
    {
        var proposal = new TableClassificationProposal(
            ProposalId: Guid.NewGuid(),
            TableIdentifier: new TableIdentifier("finance", "payroll", "salaries"),
            DataOwnerSid: ownerSid,
            Status: status,
            Columns: [new ColumnClassificationProposal("salary_amount", "BIGINT", "CONFIDENTIAL", rank, null, "REDACT_FULL", 0.99, false)],
            CreatedAtUtc: DateTimeOffset.UtcNow,
            TenantId: tenantId ?? DefaultTestTenant);
        await _factory.Services.GetRequiredService<IClassificationProposalStore>().SaveProposalAsync(proposal);
        return proposal;
    }

    private static string DecisionPath(TableClassificationProposal p) =>
        $"/api/v1/governance/classification/proposals/{p.ProposalId}/decision";

    [Fact]
    public async Task SR_H_04_Decision_ClientSuppliedProposal_IsRejected()
    {
        var client = CreateClient(new Sid("S-1-5-21-ADMIN-1"));
        var proposal = await SeedProposalAsync("S-1-5-21-ADMIN-1", rank: 4);

        // A client-supplied proposal is an unknown member of the decision body.
        var resp = await client.PostAsJsonAsync(DecisionPath(proposal), new { action = "APPROVE", proposal });

        resp.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var stored = await _factory.Services.GetRequiredService<IClassificationProposalStore>().GetProposalByIdAsync(proposal.ProposalId, DefaultTestTenant);
        stored!.Status.ShouldBe("PENDING_OWNER_REVIEW");
    }

    [Fact]
    public async Task SR_H_04_Decision_ForgedReviewerIdentity_IsRejected()
    {
        var client = CreateClient(new Sid("S-1-5-21-ADMIN-1"));
        var proposal = await SeedProposalAsync("S-1-5-21-ADMIN-1", rank: 1);

        // Claims to be someone else / another role.
        (await client.PostAsJsonAsync(DecisionPath(proposal), new { action = "APPROVE", reviewerSid = "S-1-5-21-SOMEONE-ELSE" }))
            .StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        // A Data Governance member decides as DATA_GOVERNANCE_REVIEWER; claiming the owner role instead is a forgery.
        (await client.PostAsJsonAsync(DecisionPath(proposal), new { action = "APPROVE", reviewerRole = "DATA_OWNER" }))
            .StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task SR_H_04_Approve_WithUnsetDataOwner_ByNonGovernanceCaller_IsForbidden()
    {
        // Neither Data Governance nor an owner: a compliance role alone decides nothing any more (no second stage), fail closed.
        var client = CreateClient(new Sid("S-1-5-21-COMPLIANCE-1"), ["ComplianceReviewer", "Consumer"]);
        var proposal = await SeedProposalAsync(ownerSid: null, rank: 1, status: "UNCLASSIFIED");

        var resp = await client.PostAsJsonAsync(
            DecisionPath(proposal),
            new { action = "APPROVE" });
        resp.StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        var rej = await client.PostAsJsonAsync(
            DecisionPath(proposal),
            new { action = "REJECT", reason = "no" });
        rej.StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        var stored = await _factory.Services.GetRequiredService<IClassificationProposalStore>().GetProposalByIdAsync(proposal.ProposalId, DefaultTestTenant);
        stored!.Status.ShouldBe("UNCLASSIFIED");
    }

    [Fact]
    public async Task Single_approval_governance_member_decides_alone()
    {
        // Amendment 2: one Data Governance member decides, also a legacy proposal waiting for the retired second stage.
        var client = CreateClient(new Sid("S-1-5-21-DG-MEMBER"), ["GovernanceAdmin"]);
        var proposal = await SeedProposalAsync(ownerSid: "S-1-5-21-OWNER-ZED", rank: 1, status: "PENDING_GOVERNANCE_REVIEW");

        var resp = await client.PostAsJsonAsync(
            DecisionPath(proposal),
            new { action = "APPROVE" });
        resp.StatusCode.ShouldBe(HttpStatusCode.OK);

        var stored = await _factory.Services.GetRequiredService<IClassificationProposalStore>().GetProposalByIdAsync(proposal.ProposalId, DefaultTestTenant);
        stored!.Status.ShouldBe("CLASSIFIED");
        stored.ApprovedBySid.ShouldBe("S-1-5-21-DG-MEMBER");
    }

    [Fact]
    public async Task SR_H_04_Approve_ByMatchingOwner_ClassifiesLowRiskProposal()
    {
        var client = CreateClient(new Sid("S-1-5-21-OWNER-ZED"), ["GovernanceAdmin"]);
        var proposal = await SeedProposalAsync("S-1-5-21-OWNER-ZED", rank: 1);

        var resp = await client.PostAsJsonAsync(
            DecisionPath(proposal),
            new { action = "APPROVE" });
        resp.StatusCode.ShouldBe(HttpStatusCode.OK);

        // Sealed proposals cannot be approved again.
        var again = await client.PostAsJsonAsync(
            DecisionPath(proposal),
            new { action = "APPROVE" });
        again.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task GovernanceWorkflowHook_WhenRegisteredInDi_InterceptsClassificationAndTransitions()
    {
        var testHook = new RecordingGovernanceWorkflowHook();

        using var customFactory = _factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureServices(services =>
            {
                services.AddSingleton<IGovernanceWorkflowHook>(testHook);
            });
        });

        var client = customFactory.CreateClient();
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-TEST-HOOK-USER");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");

        var context = new TableClassificationContext(
            TableIdentifier: new TableIdentifier("sales", "orders", "invoices"),
            Columns: [new ColumnMetadataContext("invoice_id", "BIGINT")],
            ExistingDataOwnerSid: "S-1-5-21-TEST-OWNER");

        var response = await client.PostAsJsonAsync("/api/v1/governance/classification/classify-table", context, OmitNulls);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);

        // Verify hook was executed before classification
        testHook.BeforeClassifyCount.ShouldBeGreaterThan(0);
    }

    private sealed class RecordingGovernanceWorkflowHook : IGovernanceWorkflowHook
    {
        public int BeforeClassifyCount { get; private set; }
        public int WorkflowTransitionCount { get; private set; }

        public ValueTask OnBeforeClassifyAsync(TableClassificationContext context, CancellationToken ct = default)
        {
            BeforeClassifyCount++;
            return ValueTask.CompletedTask;
        }

        public ValueTask OnWorkflowTransitionAsync(
            TableClassificationProposal proposal,
            TableClassificationApprovalRequest request,
            TableClassificationApprovalResult result,
            CancellationToken ct = default)
        {
            WorkflowTransitionCount++;
            return ValueTask.CompletedTask;
        }
    }
}
