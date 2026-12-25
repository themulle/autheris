namespace Autheris.Tests.Unit.Lineage;

using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Compliance;
using Autheris.Application.Lineage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Lineage;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

public class TableDownstreamConsumersAndGdprTests
{
    private readonly IConsentRepository _consentRepo = Substitute.For<IConsentRepository>();
    private readonly IContainerOwnership _ownershipRepo = Substitute.For<IContainerOwnership>();
    private readonly IAuditLogRepository _auditRepo = Substitute.For<IAuditLogRepository>();
    private readonly ITableMetadataRepository _tableMetadataRepo = Substitute.For<ITableMetadataRepository>();
    private readonly LineageGraphStore _graphStore = new();
    private readonly LineageImpactAnalyzerService _sut;

    public TableDownstreamConsumersAndGdprTests()
    {
        _sut = new LineageImpactAnalyzerService(
            _consentRepo,
            _ownershipRepo,
            _graphStore,
            _auditRepo,
            _tableMetadataRepo,
            NullLogger<LineageImpactAnalyzerService>.Instance);
    }

    [Fact]
    public async Task GetTableConsumersAsync_WithDownstreamDashboardsAndHighVolume_CalculatesCriticalRiskAndMitigations()
    {
        var table = new TableIdentifier("sales", "dbo", "orders");
        var rootId = table.ToString();

        var ordersNode = new LineageNode(rootId, "orders", LineageNodeType.Table, ["dash_sales", "pipeline_etl"], "Sales Team", "sales-lead@corp.local");
        var dashNode = new LineageNode("dash_sales", "Executive Sales KPI Dashboard", LineageNodeType.Dashboard, [], "BI Team", "bi-admin@corp.local");
        var pipeNode = new LineageNode("pipeline_etl", "Sales Warehouse Daily ETL", LineageNodeType.Pipeline, [], "Data Eng", "dataeng@corp.local");

        _graphStore.UpdateGraph([ordersNode, dashNode, pipeNode]);

        var now = DateTimeOffset.UtcNow;
        var fakeLogs = new List<AuditLogEntry>
        {
            new() { OccurredAt = now.AddDays(-2), ActorSid = new Sid("S-1-5-21-USER1"), TargetTable = rootId, Decision = "ALLOW", EventType = "TABLE_QUERY" },
            new() { OccurredAt = now.AddDays(-1), ActorSid = new Sid("S-1-5-21-USER2"), TargetTable = rootId, Decision = "ALLOW", EventType = "TABLE_QUERY" },
            new() { OccurredAt = now.AddHours(-3), ActorSid = new Sid("SP-ETL-SERVICE-PRINCIPAL"), TargetTable = rootId, Decision = "ALLOW", EventType = "TABLE_QUERY" },
            new() { OccurredAt = now.AddHours(-1), ActorSid = new Sid("S-1-5-21-USER1"), TargetTable = rootId, Decision = "ALLOW", EventType = "TABLE_QUERY" }
        };

        _auditRepo.QueryAuditLogsAsync(
            targetTable: rootId,
            actorSid: null,
            since: Arg.Any<DateTimeOffset>(),
            limit: Arg.Any<int>(),
            ct: Arg.Any<CancellationToken>())
            .Returns(fakeLogs);

        // SEC M-15: Runtime-Consumer (Zugriffsprotokoll) nur für Owner/Delegierte, GovernanceAdmin und PrivacyAdmin.
        var adminContext = new CallerSecurityContext(
            new Sid("S-1-5-21-ADMIN"),
            [],
            ["GovernanceAdmin"],
            IsGovernanceAdmin: true);

        var report = await _sut.GetTableConsumersAsync(table, timeWindowDays: 30, callerContext: adminContext);

        report.ShouldNotBeNull();
        report.Table.ShouldBe("sales.dbo.orders");
        report.TotalDownstreamCount.ShouldBe(2); // Dashboard + Pipeline
        report.ActiveReadersCount.ShouldBe(3); // USER1, USER2, SP-ETL-SERVICE-PRINCIPAL
        report.BreakingChangeRisk.ShouldBe("CRITICAL"); // Dashboards + >= 3 active readers

        report.DownstreamConsumers.ShouldContain(d => d.Type == LineageNodeType.Dashboard && d.Name == "Executive Sales KPI Dashboard");
        report.DownstreamConsumers.ShouldContain(d => d.Type == LineageNodeType.Pipeline && d.Name == "Sales Warehouse Daily ETL");

        // Admin sees unmasked owner email
        var dash = report.DownstreamConsumers.First(d => d.Id == "dash_sales");
        dash.OwnerEmail.ShouldBe("bi-admin@corp.local");

        // Runtime consumers categorized
        var spConsumer = report.RuntimeConsumers.FirstOrDefault(c => c.ActorSid == "SP-ETL-SERVICE-PRINCIPAL");
        spConsumer.ShouldNotBeNull();
        spConsumer.ClientType.ShouldBe("ServicePrincipal");
        spConsumer.QueryCount.ShouldBe(1);

        var user1Consumer = report.RuntimeConsumers.FirstOrDefault(c => c.ActorSid == "S-1-5-21-USER1");
        user1Consumer.ShouldNotBeNull();
        user1Consumer.QueryCount.ShouldBe(2);

        // Mitigations contain dashboard and pipeline warnings
        report.RecommendedMitigations.ShouldContain(m => m.Contains("Executive Sales KPI Dashboard"));
        report.RecommendedMitigations.ShouldContain(m => m.Contains("Sales Warehouse Daily ETL"));
        report.RecommendedMitigations.ShouldContain(m => m.Contains("deprecation period"));
    }

    [Fact]
    public async Task GetTableConsumersAsync_CallerIsNonAdmin_MasksOwnerEmails()
    {
        var table = new TableIdentifier("hr", "dbo", "employees");
        var rootId = table.ToString();

        var empNode = new LineageNode(rootId, "employees", LineageNodeType.Table, ["hr.dbo.headcount"], "HR Team", "hr@corp.local");
        var dashNode = new LineageNode("hr.dbo.headcount", "headcount", LineageNodeType.Table, [], "HR Analytics", "hr-analytics@corp.local");

        _graphStore.UpdateGraph([empNode, dashNode]);

        _auditRepo.QueryAuditLogsAsync(
            targetTable: rootId,
            actorSid: null,
            since: Arg.Any<DateTimeOffset>(),
            limit: Arg.Any<int>(),
            ct: Arg.Any<CancellationToken>())
            .Returns(new List<AuditLogEntry>());

        var nonAdmin = new CallerSecurityContext(
            new Sid("S-1-5-21-REGULAR-USER"),
            [],
            ["Analyst"],
            IsGovernanceAdmin: false);

        _ownershipRepo.IsAuthorizedApproverForTableAsync(table, nonAdmin.UserSid, Arg.Any<CancellationToken>())
            .Returns(false);

        var report = await _sut.GetTableConsumersAsync(table, timeWindowDays: 30, callerContext: nonAdmin with { IsDatasetVisible = (_, _) => Task.FromResult(true) });

        var dash = report.DownstreamConsumers.ShouldHaveSingleItem();
        dash.OwnerTeam.ShouldBe("HR Analytics");
        dash.OwnerEmail.ShouldBeNull(); // Masked!
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GetTableConsumersAsync_CallerIsNonAdmin_SeesOnlyVisibleDownstreamDatasets()
    {
        var table = new TableIdentifier("sales", "dbo", "orders");
        var rootId = table.ToString();
        var root = new LineageNode(rootId, "orders", LineageNodeType.Table, ["sales.dbo.invoices", "hr.secret.bonus_calc"], "Sales", null);
        var visible = new LineageNode("sales.dbo.invoices", "invoices", LineageNodeType.Table, [], "Sales", null);
        var hidden = new LineageNode("hr.secret.bonus_calc", "bonus_calc", LineageNodeType.Table, ["hr.secret.payroll"], "HR", null);
        var behindHidden = new LineageNode("hr.secret.payroll", "payroll", LineageNodeType.Table, [], "HR", null);
        _graphStore.UpdateGraph([root, visible, hidden, behindHidden]);
        _auditRepo.QueryAuditLogsAsync(targetTable: rootId, actorSid: null, since: Arg.Any<DateTimeOffset>(), limit: Arg.Any<int>(), ct: Arg.Any<CancellationToken>())
            .Returns(new List<AuditLogEntry>());
        var nonAdmin = new CallerSecurityContext(new Sid("S-1-5-21-REGULAR-USER"), [], ["Analyst"], IsGovernanceAdmin: false);
        _ownershipRepo.IsAuthorizedApproverForTableAsync(table, nonAdmin.UserSid, Arg.Any<CancellationToken>()).Returns(false);

        var report = await _sut.GetTableConsumersAsync(
            table, 30, nonAdmin with { IsDatasetVisible = (id, _) => Task.FromResult(id.ToString() is "sales.dbo.orders" or "sales.dbo.invoices") });

        report.DownstreamConsumers.Select(d => d.Id).ShouldBe(["sales.dbo.invoices"]);
        report.TotalDownstreamCount.ShouldBe(1);
        report.RecommendedMitigations.ShouldAllBe(m => !m.Contains("bonus_calc") && !m.Contains("payroll"));

        var withoutPredicate = await _sut.GetTableConsumersAsync(table, 30, nonAdmin);
        withoutPredicate.DownstreamConsumers.ShouldBeEmpty();
    }

    [Fact]
    public async Task GetGdprDataDisclosureReportAsync_WithGdprArticle9Table_GeneratesArticle15Report()
    {
        var table = new TableIdentifier("healthcare", "dbo", "patient_diagnoses");
        var rootId = table.ToString();

        var meta = new TableMetadata
        {
            Identifier = table,
            Table = new Table
            {
                TableName = "patient_diagnoses",
                SchemaName = "dbo"
            },
            Columns = [new TableColumn { ColumnName = "diagnosis_code", DataType = "varchar" }],
            ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("diagnosis_code"),
            ColumnMaskingRules = new Dictionary<string, MaskingRule>
            {
                ["diagnosis_code"] = new MaskingRule { RuleType = "REDACT" }
            }
        };

        _tableMetadataRepo.GetTableMetadataAsync(table, Arg.Any<CancellationToken>()).Returns(meta);

        var now = DateTimeOffset.UtcNow;
        var auditLogs = new List<AuditLogEntry>
        {
            new()
            {
                OccurredAt = now.AddDays(-10),
                ActorSid = new Sid("S-1-5-21-DOCTOR-A"),
                TargetTable = rootId,
                TargetColumn = "diagnosis_code",
                Decision = "ALLOW",
                EventType = "TABLE_QUERY"
            },
            new()
            {
                OccurredAt = now.AddDays(-2),
                ActorSid = new Sid("svc_ehr_sync_daemon"),
                TargetTable = rootId,
                TargetColumn = "patient_id",
                Decision = "ALLOW",
                EventType = "TABLE_QUERY"
            }
        };

        _auditRepo.QueryAuditLogsAsync(
            targetTable: rootId,
            actorSid: null,
            since: Arg.Any<DateTimeOffset>(),
            limit: Arg.Any<int>(),
            ct: Arg.Any<CancellationToken>())
            .Returns(auditLogs);

        var callerContext = new CallerSecurityContext(
            new Sid("S-1-5-21-PRIVACY-OFFICER"),
            [],
            ["GovernanceAdmin"],
            IsGovernanceAdmin: true);
        var gdprService = new GdprDisclosureReportService(_ownershipRepo, _auditRepo, _tableMetadataRepo);
        var report = await gdprService.GetGdprDataDisclosureReportAsync(table, subjectSid: null, timeWindowDays: 365, callerContext: callerContext);

        report.ShouldNotBeNull();
        report.TargetTable.ShouldBe("healthcare.dbo.patient_diagnoses");
        report.TotalAccessEvents.ShouldBe(2);
        report.DisclosedRecipients.Count.ShouldBe(2);

        // Sensitivity category classified as confidential business / PII data
        report.SensitivityCategories.ShouldContain(s => s.Contains("CONFIDENTIAL_BUSINESS_DATA"));

        // Recipient classification
        var svcRecipient = report.DisclosedRecipients.First(r => r.RecipientSid == "svc_ehr_sync_daemon");
        svcRecipient.RecipientCategory.ShouldBe("ServicePrincipal");

        var docRecipient = report.DisclosedRecipients.First(r => r.RecipientSid == "S-1-5-21-DOCTOR-A");
        docRecipient.RecipientCategory.ShouldBe("InteractiveUser");
        docRecipient.AccessedColumns.ShouldContain("diagnosis_code");
        docRecipient.MaskingRuleApplied.ShouldBe("diagnosis_code: REDACT");

        // Legal basis notice
        report.LegalBasisNotice.ShouldContain("is not a complete answer to a GDPR Art. 15 request");
    }
}
