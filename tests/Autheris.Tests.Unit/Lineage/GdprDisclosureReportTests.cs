namespace Autheris.Tests.Unit.Lineage;

using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Paging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Compliance;
using Autheris.Application.Lineage;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>MISC-11: the table access report lists the readers of the subject's table, never filters by the subject as actor, and never claims completeness it lacks.</summary>
public sealed class GdprDisclosureReportTests
{
    private static readonly TableIdentifier Salary = new("finance", "dbo", "salary");
    private static readonly Sid Employee = new("S-1-5-21-employee-42");
    private static readonly Sid HrAnalyst = new("S-1-5-21-hr-analyst");
    private static readonly CallerSecurityContext PrivacyAdminContext = new(
        new Sid("S-1-5-21-privacy-admin"),
        [],
        ["GovernanceAdmin"],
        IsGovernanceAdmin: true);

    private static AuditLogEntry Read(Sid actor, string decision = "ALLOW") => new()
    {
        ActorSid = actor,
        TargetTable = Salary.ToString(),
        Decision = decision,
        EventType = "QUERY",
        TargetColumn = "salary"
    };

    private static TableMetadata SalaryTable(bool hidden = false, bool active = true) => new()
    {
        Identifier = Salary,
        Table = new Table { TableName = "salary", SchemaName = "dbo", SourceName = "finance", IsActive = active, DiscoveryHidden = hidden }
    };

    private static (GdprDisclosureReportService Sut, IAuditLogRepository Audit) Create(
        IReadOnlyList<AuditLogEntry> entries,
        int? cap = null,
        TableMetadata? table = null,
        IReadOnlyList<AuditLogEntry>? statementEntries = null,
        bool owner = false)
    {
        var audit = Substitute.For<IAuditLogRepository>();
        audit.QueryAuditLogsAsync(Arg.Any<string?>(), Arg.Any<Sid?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(call => Task.FromResult<IReadOnlyList<AuditLogEntry>>(entries.Take(call.ArgAt<int>(3)).ToList()));
        audit.QueryAuditLogPageAsync(Arg.Any<AuditLogPageQuery>(), Arg.Any<CancellationToken>())
            .Returns(call =>
            {
                var query = call.Arg<AuditLogPageQuery>();
                var items = (statementEntries ?? []).Where(e => query.EventTypes?.Contains(e.EventType) ?? true).ToList();
                return Task.FromResult(new AuditLogPage(items, null));
            });
        var ownership = Substitute.For<IContainerOwnership>();
        ownership.IsAuthorizedApproverForTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>()).Returns(owner);
        var sut = new GdprDisclosureReportService(
            ownership,
            audit,
            new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(table ?? SalaryTable()),
            cap == null ? null : Options.Create(new GdprReportOptions { MaxAuditEvents = cap.Value }));
        return (sut, audit);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SubjectReport_DoesNotFilterBySubjectAsActor()
    {
        var (sut, audit) = Create([Read(HrAnalyst)]);

        await sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, PrivacyAdminContext, CancellationToken.None);

        await audit.Received(1).QueryAuditLogsAsync(
            Arg.Any<string?>(), Arg.Is<Sid?>(s => s == null), Arg.Any<DateTimeOffset?>(), Arg.Any<int>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SubjectReport_ExcludesSubjectFromRecipients()
    {
        var (sut, _) = Create([Read(Employee), Read(HrAnalyst)]);

        var report = await sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, PrivacyAdminContext, CancellationToken.None);

        report.DisclosedRecipients.ShouldNotContain(r => r.RecipientSid == Employee.Value);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SubjectReport_ListsOtherReaders()
    {
        var (sut, _) = Create([Read(HrAnalyst), Read(HrAnalyst), Read(Employee)]);

        var report = await sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, PrivacyAdminContext, CancellationToken.None);

        var recipient = report.DisclosedRecipients.ShouldHaveSingleItem();
        recipient.RecipientSid.ShouldBe(HrAnalyst.Value);
        recipient.TotalQueries.ShouldBe(2);
        report.EvidenceLevel.ShouldBe("TableLevel");
        report.IsComplete.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task AuditCapHit_MarksIncomplete()
    {
        var (sut, _) = Create([Read(HrAnalyst), Read(HrAnalyst), Read(HrAnalyst)], cap: 2);

        var report = await sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, PrivacyAdminContext, CancellationToken.None);

        report.IsComplete.ShouldBeFalse();
        report.IncompletenessReasons.ShouldNotBeNull();
        report.IncompletenessReasons.ShouldNotBeEmpty();
        report.TotalAccessEvents.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnresolvedSubjectScope_Throws422Exception()
    {
        var (sut, audit) = Create([Read(HrAnalyst)]);

        await Should.ThrowAsync<GdprSubjectScopeUnresolvedException>(
            () => sut.GetGdprDataDisclosureReportAsync(null, Employee, 365, PrivacyAdminContext, CancellationToken.None));

        await audit.DidNotReceiveWithAnyArgs().QueryAuditLogsAsync(default, default, default, default, default);
    }

    private static AuditLogEntry StatementEntry(string details) => new()
    {
        ActorSid = HrAnalyst,
        TargetTable = "finance",
        Decision = "ALLOW",
        EventType = "WEBSQL_QUERY",
        DetailsJson = details
    };

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableLevelSqlReads_AreListedAsRecipients()
    {
        var (sut, _) = Create([Read(HrAnalyst), Read(HrAnalyst)]);

        var report = await sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, PrivacyAdminContext, CancellationToken.None);

        report.DisclosedRecipients.ShouldHaveSingleItem().TotalQueries.ShouldBe(2);
        report.IsComplete.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WindowWithSqlStatementRecordsThatNameNoTables_IsMarkedIncomplete()
    {
        var legacy = StatementEntry("{\"originalSql\":\"SELECT 1\",\"originalSqlHash\":\"abc\",\"dataSource\":\"finance\"}");
        var (sut, _) = Create([Read(HrAnalyst)], statementEntries: [legacy]);

        var report = await sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, PrivacyAdminContext, CancellationToken.None);

        report.IsComplete.ShouldBeFalse();
        report.IncompletenessReasons.ShouldNotBeNull().ShouldContain(r => r.Contains("cannot be attributed", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WindowWithOnlyAttributedStatementRecords_StaysComplete()
    {
        var attributed = StatementEntry("{\"originalSqlHash\":\"abc\",\"dataSource\":\"finance\",\"tableEntries\":true}");
        var materialization = StatementEntry("{\"operation\":\"materialize\",\"source_statement_digest\":\"abc\"}");
        var (sut, _) = Create([Read(HrAnalyst)], statementEntries: [attributed, materialization]);

        var report = await sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, PrivacyAdminContext, CancellationToken.None);

        report.IsComplete.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnknownTable_IsNotFound_ForAnAuthorizedCaller()
    {
        var (sut, audit) = Create([Read(HrAnalyst)], table: SalaryTable() with { Identifier = new TableIdentifier("finance", "dbo", "other") });

        await Should.ThrowAsync<TableNotFoundException>(
            () => sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, PrivacyAdminContext, CancellationToken.None));

        await audit.DidNotReceiveWithAnyArgs().QueryAuditLogsAsync(default, default, default, default, default);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(false, false, false)]   // unknown table
    [InlineData(true, true, false)]     // hidden table
    [InlineData(true, false, true)]     // inactive table
    public async Task SelfView_OfAnUnknownOrHiddenTable_GivesOneAnswer(bool exists, bool hidden, bool inactive)
    {
        var table = exists
            ? SalaryTable(hidden: hidden, active: !inactive)
            : SalaryTable() with { Identifier = new TableIdentifier("finance", "dbo", "other") };
        var (sut, _) = Create([Read(Employee)], table: table);
        var self = new CallerSecurityContext(Employee, [], ["Reader"], IsGovernanceAdmin: false);

        await Should.ThrowAsync<TableNotFoundException>(
            () => sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, self, CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SelfView_IsMarkedPartial_AndOmitsTheSensitivityCategories()
    {
        var (sut, _) = Create([Read(Employee), Read(HrAnalyst)]);
        var self = new CallerSecurityContext(Employee, [], ["Reader"], IsGovernanceAdmin: false);

        var report = await sut.GetGdprDataDisclosureReportAsync(Salary, Employee, 365, self, CancellationToken.None);

        report.IsComplete.ShouldBeFalse();
        report.IncompletenessReasons.ShouldNotBeNull().ShouldContain(r => r.StartsWith("Partial view", StringComparison.Ordinal));
        report.SensitivityCategories.ShouldBeEmpty();
        report.DisclosedRecipients.ShouldHaveSingleItem().RecipientSid.ShouldBe(Employee.Value);
    }
}
