using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Services;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance;

/// <summary>
/// #1940: one Git commit (one <c>*.api.yaml</c> + one <c>*.openapi.json</c>) yields a table with owner, classification and consent, through
/// the real declarative consent service (justification, validity, grant policy, four-eyes rule and GITOPS_CONSENT_APPLY audit).
/// </summary>
public sealed class HttpApiSyncGovernanceCommitTests
{
    private const string Commit = "0123456789abcdef";
    private static readonly Sid SyncSid = new("S-1-5-21-1000-SYNC");
    private static readonly Sid OwnerGroup = new("S-1-5-21-1000-CRM-OWNERS");
    private static readonly Guid Container = Guid.Parse("22222222-2222-2222-2222-222222222222");
    private static readonly TableIdentifier CustomerId = new("default", "crm", "customer");

    private const string OpenApi = """
        {
          "openapi": "3.0.3",
          "info": { "title": "CRM", "version": "1" },
          "paths": { "/v1/customers": { "get": { "summary": "List customers" } } },
          "components": { "schemas": { "Customer": { "properties": { "id": { "type": "string" }, "email": { "type": "string" } } } } }
        }
        """;


    private static Harness Create()
    {
        var tables = new InMemoryTableMetadataRepository();
        var consents = Substitute.For<IConsentRepository>();
        consents.GetActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<TableIdentifier>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>(Array.Empty<Consent>()));
        var consentService = new DeclarativeConsentApplyService(tables, consents, Substitute.For<IAuditLogRepository>());

        var domains = Substitute.For<IGovernanceDomainRepository>();
        domains.ListAsync(Arg.Any<int>(), Arg.Any<int>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult<IReadOnlyList<GovernanceDomain>>(
            [new GovernanceDomain(Container, "CRM", null, null, OwnerGroup, ProtectionClass.Internal, CatalogVisibilityMode.OnRequest, false, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch)]));

        var writer = Substitute.For<IIngestionColumnWriter>();
        writer.CanWriteTableProtection.Returns(true);
        writer.CanWriteColumns.Returns(true);
        writer.SetTableProtectionAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<ProtectionClass?>(), Arg.Any<string?>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(call => Task.FromResult(new DomainServiceResult<ProtectionWriteOutcome>(
                DomainServiceStatus.Ok,
                new ProtectionWriteOutcome(call.ArgAt<string>(1), Guid.Empty, null, new EffectiveProtection(
                    new ContainerRef(ContainerKind.Domain, Container), OwnerGroup, ProtectionClass.Confidential, ProtectionClass.Confidential, null,
                    new Dictionary<string, ColumnProtection>(), CatalogVisibilityMode.OnRequest)))));

        var owners = Substitute.For<IHttpApiSyncOwnerAssigner>();
        owners.AssignAsync(Arg.Any<SecurityPrincipalContext>(), Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);
        var audit = Substitute.For<IAuditWriter>();

        var capabilities = Substitute.For<IGovernanceCapabilities>();
        capabilities.IsGovernance(Arg.Any<ClaimsPrincipal?>()).Returns(call => call.ArgAt<ClaimsPrincipal?>(0)?.IsInRole("GovernanceAdmin") == true);
        var stage = new HttpApiSyncGovernanceStage(tables, domains, Substitute.For<IProtectionSnapshotProvider>(), capabilities, writer, consentService, owners, audit);
        var service = new HttpApiSyncService(tables, audit, Autheris.Application.Plugins.NoPluginManager.Instance, governance: stage);
        return new Harness(service, tables, consents, writer, owners, audit);
    }

    private static HttpApiSyncRequest Request(string grantee, string? planHash = null)
    {
        var validUntil = DateTimeOffset.UtcNow.AddDays(30).ToString("yyyy-MM-dd'T'00:00:00'Z'", CultureInfo.InvariantCulture);
        var apiYaml = $"""
            sourceName: crm
            baseUrl: https://crm.example.com
            tables:
              customer:
                owner: {OwnerGroup.Value}
                classification: confidential
                columns:
                  email: {"{"} pii: true, maskingRule: redact {"}"}
                consent:
                  - granteeType: Group
                    granteeRef: {grantee}
                    effect: Allow
                    validUntil: {validUntil}
                    description: integration test grant for the CRM analytics team
            """;
        var roles = new HashSet<string>(StringComparer.Ordinal) { "DataProductSync", "GovernanceAdmin" };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, SyncSid.Value), .. roles.Select(r => new Claim(ClaimTypes.Role, r))],
            "test"));
        var caller = new HttpApiSyncCaller(SyncSid, ViaSyncPath: true)
        {
            Security = new SecurityPrincipalContext
            {
                UserSid = SyncSid,
                GroupSids = new HashSet<Sid> { new("S-1-5-21-1000-PIPELINES") },
                Roles = roles,
                AuthenticationScheme = "test",
                GroupResolutionStatus = Autheris.Domain.Identity.GroupResolutionStatus.Complete,
                Principal = principal
            }
        };
        return new HttpApiSyncRequest(
            caller,
            Commit,
            [new HttpApiSyncFile("apis/crm.api.yaml", apiYaml), new HttpApiSyncFile("apis/crm.openapi.json", OpenApi)],
            PlanHash: planHash);
    }

    [Fact]
    public async Task OneCommit_CreatesTable_WithOwnerClassificationAndConsent()
    {
        var h = Create();
        var plan = await h.Service.PlanAsync(Request("S-1-5-21-1000-ANALYSTS"));
        plan.Governance.ShouldNotBeNull().Select(g => g.Kind).ShouldBe(["owner", "classification", "pii", "maskingRule", "consent"], ignoreOrder: true);

        var result = await h.Service.ApplyAsync(Request("S-1-5-21-1000-ANALYSTS", plan.PlanHash));

        result.Applied.ShouldBeTrue();
        var table = h.Tables.Peek(CustomerId).ShouldNotBeNull();
        table.ColumnMaskingRules["email"].RuleType.ShouldBe("REDACT");
        await h.Writer.Received(1).SetTableProtectionAsync(HttpApiSyncGovernanceStage.ProtectionActor, CustomerId.ToString(), ProtectionClass.Confidential, null, false, Arg.Any<CancellationToken>());
        await h.Owners.Received(1).AssignAsync(Arg.Any<SecurityPrincipalContext>(), Container, CustomerId.ToString(), Arg.Any<CancellationToken>());
        await h.Consents.Received(1).ReplaceConsentsAsync(
            Arg.Any<IReadOnlyList<Guid>>(),
            Arg.Is<IReadOnlyList<Consent>>(l => l.Count == 1 && l[0].GranteeSid == new Sid("S-1-5-21-1000-ANALYSTS") && l[0].TableIdentifier.Equals(CustomerId)),
            Arg.Any<Sid>(),
            Arg.Any<string>(),
            Arg.Any<ConsentRevocationAuthority>(),
            Arg.Is<IReadOnlyList<AuditLogEntry>?>(a => a != null && a.Any(e => e.EventType == "GITOPS_CONSENT_APPLY")),
            Arg.Any<CancellationToken>());
        await h.Audit.Received().RecordRequiredAsync(
            Arg.Is<AuditLogEntry>(e => e.EventType == Autheris.Domain.Audit.AuditEventTypes.HttpApiSyncGovernanceApplied && e.ActorSid == SyncSid),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OneCommit_GrantToAGroupOfTheSyncIdentity_IsRefused_AndNothingIsWritten()
    {
        var h = Create();

        var rejected = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => h.Service.ApplyAsync(Request("S-1-5-21-1000-PIPELINES")));

        rejected.Reason.ShouldBe(HttpApiSyncReasons.ConsentRejected);
        h.Tables.Peek(CustomerId).ShouldBeNull();
        await h.Consents.DidNotReceiveWithAnyArgs().ReplaceConsentsAsync(
            Arg.Any<IReadOnlyList<Guid>>(),
            Arg.Any<IReadOnlyList<Consent>>(),
            Arg.Any<Sid>(),
            Arg.Any<string>(),
            Arg.Any<ConsentRevocationAuthority>(),
            Arg.Any<IReadOnlyList<AuditLogEntry>?>(),
            Arg.Any<CancellationToken>());
    }

    private sealed record Harness(
        HttpApiSyncService Service,
        InMemoryTableMetadataRepository Tables,
        IConsentRepository Consents,
        IIngestionColumnWriter Writer,
        IHttpApiSyncOwnerAssigner Owners,
        IAuditWriter Audit);
}
