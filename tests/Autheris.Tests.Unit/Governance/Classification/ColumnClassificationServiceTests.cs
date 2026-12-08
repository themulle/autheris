namespace Autheris.Tests.Unit.Governance.Classification;

using System.Text.Json;
using Autheris.Application.Audit;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using NSubstitute;
using Shouldly;
using Xunit;
using static ColumnClassificationFixture;

[Trait("Category", "Security")]
public sealed class ColumnClassificationServiceTests
{
    private static Task<DomainServiceResult<ColumnClassificationOutcome>> Apply(
        ColumnClassificationFixture f,
        SecurityPrincipalContext principal,
        ColumnClassificationEdit edit,
        bool dryRun = false,
        ClassificationAdminScope scope = ClassificationAdminScope.Tenant,
        Guid? columnId = null) =>
        f.Service.ApplyAsync(ColumnClassificationCaller.Manual(principal, scope), ColumnRef.ById((columnId ?? ColumnId).ToString()), edit, dryRun);

    [Fact]
    public async Task Manual_ReplacesIngestionRow_RecordsPreviousSource()
    {
        var f = Create();
        f.Store.Respond = write => new ColumnClassificationWriteResult(
            ColumnWriteOutcome.Applied,
            new ColumnClassificationState([("tenant-a", "PII", "INGESTION")], null),
            new ColumnClassificationState([("tenant-a", "PII", write.Source)], null));

        var result = await Apply(f, GovernanceAdmin(), Add("PII"));

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        f.Store.Writes.ShouldHaveSingleItem().Source.ShouldBe("ADMIN");
        var entry = f.Audits.Entries.ShouldHaveSingleItem();
        using var doc = JsonDocument.Parse(entry.DetailsJson);
        doc.RootElement.GetProperty("previousSources").EnumerateArray().Select(e => e.GetString()).ShouldBe(["INGESTION"]);
        doc.RootElement.GetProperty("source").GetString().ShouldBe("ADMIN");
        doc.RootElement.GetProperty("before").GetProperty("codes")[0].GetProperty("source").GetString().ShouldBe("INGESTION");
    }

    [Fact]
    public async Task Owner_And_Admin_ShareRank()
    {
        var f = Create();

        (await Apply(f, Owner(), Add("PII"))).Status.ShouldBe(DomainServiceStatus.Ok);
        (await Apply(f, GovernanceAdmin(), Add("FINANCIAL"))).Status.ShouldBe(DomainServiceStatus.Ok);

        f.Store.Writes.Select(w => w.Source).ShouldBe(["OWNER", "ADMIN"]);
        ClassificationSource.Rank("OWNER").ShouldBe(ClassificationSource.Rank("ADMIN"));
        f.Store.Writes.ShouldAllBe(w => w.Scope == "tenant-a" && !w.OwnSourceRemovalsOnly);
    }

    [Fact]
    public async Task NonOwner_Forbidden()
    {
        var f = Create();

        var result = await Apply(f, Stranger(), Add("PII"));

        result.Status.ShouldBe(DomainServiceStatus.Forbidden);
        f.Store.Writes.ShouldBeEmpty();
        f.Audits.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task TableDelegateWithoutOwnerGroup_Forbidden()
    {
        // A table delegate that is neither a governance administrator nor a member of the container owner group has no authority.
        var f = Create();
        var delegateOnly = Principal("S-1-DELEGATE", "tenant-a", "Consumer");

        (await Apply(f, delegateOnly, Add("PII"))).Status.ShouldBe(DomainServiceStatus.Forbidden);
        (await Apply(f, delegateOnly, new ColumnClassificationEdit(null, null, null, new ProtectionEdit(null, null)))).Status.ShouldBe(DomainServiceStatus.Forbidden);
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task DegradedGroupResolution_Forbidden()
    {
        var f = Create();

        var result = await Apply(f, Principal("S-1-OWNER", "tenant-a", "Consumer", inOwnerGroup: true, degraded: true), Add("PII"));

        result.Status.ShouldBe(DomainServiceStatus.Forbidden);
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Global_RequiresClusterAdmin()
    {
        var f = Create();

        var denied = await Apply(f, GovernanceAdmin(), Add("PII"), scope: ClassificationAdminScope.Global, columnId: UnknownColumnId);
        denied.Status.ShouldBe(DomainServiceStatus.Forbidden);
        denied.ErrorCode.ShouldBe(ColumnClassificationService.ScopeForbiddenCode);
        f.Store.Writes.ShouldBeEmpty();

        (await Apply(f, ClusterAdmin(), Add("PII"), scope: ClassificationAdminScope.Global)).Status.ShouldBe(DomainServiceStatus.Ok);
        f.Store.Writes.ShouldHaveSingleItem().Scope.ShouldBe("*");
    }

    [Fact]
    public async Task UnknownCode_422()
    {
        var f = Create();

        var result = await Apply(f, GovernanceAdmin(), Add("NOT_A_CODE"));

        result.Status.ShouldBe(DomainServiceStatus.Invalid);
        result.ErrorCode.ShouldBe(ColumnClassificationService.UnknownClassificationCode);
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task SecretDowngrade_Rejected()
    {
        // Manual: a column override can never be looser than the table class.
        var secretTable = Create(tableClass: ProtectionClass.Secret);
        var looser = await Apply(secretTable, GovernanceAdmin(), new ColumnClassificationEdit(null, null, null, new ProtectionEdit(ProtectionClass.Internal, null)));
        looser.Status.ShouldBe(DomainServiceStatus.Invalid);
        secretTable.Store.Writes.ShouldBeEmpty();

        // Ingestion: a stored Secret column is never lowered, not even by clearing the override.
        var secretColumn = Create(columnOverride: ProtectionClass.Secret);
        var caller = ColumnClassificationCaller.Ingestion("system:dbt-sync", TenantA);
        var lowered = await secretColumn.Service.ApplyAsync(
            caller, ColumnRef.ById(ColumnId.ToString()), new ColumnClassificationEdit(null, null, null, new ProtectionEdit(null, null)), dryRun: false);
        lowered.Status.ShouldBe(DomainServiceStatus.Invalid);
        lowered.ErrorCode.ShouldBe("PROTECTION_SECRET_LOWERING_FORBIDDEN");
        secretColumn.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Ingestion_cannot_lower_a_Secret_column()
    {
        var f = Create(columnOverride: ProtectionClass.Secret);
        var caller = ColumnClassificationCaller.Ingestion("system:dbt-sync", TenantA);

        foreach (var dryRun in new[] { false, true })
        {
            foreach (var edit in new[] { new ProtectionEdit(ProtectionClass.Confidential, null), new ProtectionEdit(null, null) })
            {
                var result = await f.Service.ApplyAsync(caller, ColumnRef.ById(ColumnId.ToString()), new ColumnClassificationEdit(null, null, null, edit), dryRun: dryRun);

                result.Status.ShouldBe(DomainServiceStatus.Invalid);
                result.ErrorCode.ShouldBe("PROTECTION_SECRET_LOWERING_FORBIDDEN");
                result.ErrorMessage.ShouldBe("An automated sync cannot lower Secret protection.");
            }
        }

        f.Store.Writes.ShouldBeEmpty();
        f.Audits.Entries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Owner_can_lower_a_Secret_column()
    {
        var f = Create(columnOverride: ProtectionClass.Secret);

        var lowered = await Apply(f, Owner(), new ColumnClassificationEdit(null, null, null, new ProtectionEdit(ProtectionClass.Confidential, null)));
        lowered.Status.ShouldBe(DomainServiceStatus.Ok);
        f.Store.Writes.ShouldHaveSingleItem().Protection.ShouldBe(new ProtectionEdit(ProtectionClass.Confidential, null));

        var cleared = await Apply(f, Owner(), new ColumnClassificationEdit(null, null, null, new ProtectionEdit(null, null)));
        cleared.Status.ShouldBe(DomainServiceStatus.Ok);
        f.Store.Writes.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Applied_EmitsExactlyOneColumnClassificationChanged()
    {
        var f = Create();

        var result = await Apply(f, GovernanceAdmin(), new ColumnClassificationEdit(null, ["PII", "FINANCIAL"], null, new ProtectionEdit(ProtectionClass.Secret, "PII_EMAIL")));

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        result.Value!.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        var entry = f.Audits.Entries.ShouldHaveSingleItem();
        entry.EventType.ShouldBe(AuditEventTypes.ColumnClassificationChanged);
        entry.TargetColumn.ShouldBe("email");
        entry.ActorSid.Value.ShouldBe("S-1-GOV");
        f.Commits.ShouldBe(1);
        var write = f.Store.Writes.ShouldHaveSingleItem();
        write.Protection.ShouldBe(new ProtectionEdit(ProtectionClass.Secret, "PII_EMAIL"));
        write.DryRun.ShouldBeFalse();
    }

    [Fact]
    public async Task Skipped_EmitsNoEvent()
    {
        var f = Create();
        f.Store.Respond = _ => new ColumnClassificationWriteResult(ColumnWriteOutcome.SkippedByPrecedence, ColumnClassificationState.Empty, ColumnClassificationState.Empty);

        var result = await Apply(f, GovernanceAdmin(), Add("PII"));

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        result.Value!.Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
        f.Audits.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task DryRun_NoEventNoCommit()
    {
        var f = Create();

        var result = await Apply(f, GovernanceAdmin(), Add("PII"), dryRun: true);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        result.Value!.DryRun.ShouldBeTrue();
        result.Value.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        f.Store.Writes.ShouldHaveSingleItem().DryRun.ShouldBeTrue();
        f.Audits.Entries.ShouldBeEmpty();
        f.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task TenantMismatch_404()
    {
        var f = Create(tableOwnerTenant: "tenant-b");

        var result = await Apply(f, GovernanceAdmin(), Add("PII"));

        result.Status.ShouldBe(DomainServiceStatus.NotFound);
        result.ErrorCode.ShouldBe(ColumnClassificationService.ColumnNotFoundCode);
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task UnknownColumn_And_ForeignColumn_Return_IdenticalProblem()
    {
        var foreign = Create(tableOwnerTenant: "tenant-b");
        var f = Create();

        var unknownId = await Apply(f, GovernanceAdmin(), Add("PII"), columnId: Guid.NewGuid());
        var noMetadata = await Apply(f, GovernanceAdmin(), Add("PII"), columnId: UnknownColumnId);
        var foreignColumn = await Apply(foreign, GovernanceAdmin(), Add("PII"));
        var notAGuid = await f.Service.ApplyAsync(
            ColumnClassificationCaller.Manual(GovernanceAdmin(), ClassificationAdminScope.Tenant), ColumnRef.ById("col-x"), Add("PII"), dryRun: false);

        foreach (var other in new[] { noMetadata, foreignColumn, notAGuid })
        {
            other.Status.ShouldBe(unknownId.Status);
            other.ErrorCode.ShouldBe(unknownId.ErrorCode);
            other.ErrorMessage.ShouldBe(unknownId.ErrorMessage);
        }

        unknownId.Status.ShouldBe(DomainServiceStatus.NotFound);
    }

    [Fact]
    public async Task ForeignColumnWithInvalidBody_Is404Not422()
    {
        var foreign = Create(tableOwnerTenant: "tenant-b");
        var malformed = ColumnClassificationEdit.Malformed("probe");

        (await Apply(foreign, GovernanceAdmin(), malformed)).Status.ShouldBe(DomainServiceStatus.NotFound);
        (await Apply(foreign, GovernanceAdmin(), Add("NOT_A_CODE"))).Status.ShouldBe(DomainServiceStatus.NotFound);
        (await Apply(foreign, Stranger(), malformed)).Status.ShouldBe(DomainServiceStatus.NotFound);

        var own = Create();
        (await Apply(own, Stranger(), malformed)).Status.ShouldBe(DomainServiceStatus.Forbidden);
        (await Apply(own, GovernanceAdmin(), malformed)).Status.ShouldBe(DomainServiceStatus.Invalid);
        own.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task AuditFailure_RollsBackWrite()
    {
        var failing = new Autheris.Tests.Common.Fakes.InMemoryAuditWriter(new InvalidOperationException("audit down"));
        var f = Create(audit: failing);

        await Should.ThrowAsync<InvalidOperationException>(() => Apply(f, GovernanceAdmin(), Add("PII")));

        f.Store.Writes.ShouldHaveSingleItem();
        f.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task SourceNeverReadFromRequest()
    {
        var f = Create();

        foreach (var body in new[]
                 {
                     """{"source":"ADMIN","codes":{"add":["PII"]}}""",
                     """{"codes":{"add":["PII"],"source":"ADMIN"}}""",
                     """{"protection":{"class":"SECRET","source":"ADMIN"}}"""
                 })
        {
            var edit = ColumnClassificationEdit.FromJson(JsonDocument.Parse(body).RootElement);
            edit.ShapeError.ShouldNotBeNull();
            (await Apply(f, Owner(), edit)).Status.ShouldBe(DomainServiceStatus.Invalid);
        }

        f.Store.Writes.ShouldBeEmpty();

        var valid = ColumnClassificationEdit.FromJson(JsonDocument.Parse("""{"codes":{"add":["PII"]}}""").RootElement);
        valid.ShapeError.ShouldBeNull();
        (await Apply(f, Owner(), valid)).Status.ShouldBe(DomainServiceStatus.Ok);
        f.Store.Writes.ShouldHaveSingleItem().Source.ShouldBe("OWNER");
    }

    [Fact]
    public async Task ByName_ResolvesColumnInCallerTenant()
    {
        var f = Create();

        var result = await f.Service.ApplyAsync(
            ColumnClassificationCaller.Manual(GovernanceAdmin(), ClassificationAdminScope.Tenant),
            ColumnRef.ByName(Orders.ToString(), "EMAIL"),
            Add("PII"),
            dryRun: false);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        f.Store.Writes.ShouldHaveSingleItem().TableColumnId.ShouldBe(ColumnId.ToString());
    }

    [Fact]
    public void Ingestion_Actor_MustBeSystemIdentity()
    {
        Should.Throw<ArgumentException>(() => ColumnClassificationCaller.Ingestion("S-1-USER", null));
        Should.Throw<ArgumentException>(() => ColumnClassificationCaller.Ingestion("system:", null));
        Should.NotThrow(() => ColumnClassificationCaller.Ingestion("system:dbt-sync", null));
    }

    [Fact]
    public async Task Edit_ShapeRules_AreValidatedAfterAuthorization()
    {
        var f = Create();

        (await Apply(f, GovernanceAdmin(), new ColumnClassificationEdit(["PII"], ["FINANCIAL"], null, null))).Status.ShouldBe(DomainServiceStatus.Invalid);
        (await Apply(f, GovernanceAdmin(), new ColumnClassificationEdit(null, null, null, null))).Status.ShouldBe(DomainServiceStatus.Invalid);
        (await Apply(f, GovernanceAdmin(), new ColumnClassificationEdit(null, ["PII"], ["PII"], null))).Status.ShouldBe(DomainServiceStatus.Invalid);
        (await Apply(f, GovernanceAdmin(), new ColumnClassificationEdit(null, [.. Enumerable.Repeat("PII", 65)], null, null))).Status.ShouldBe(DomainServiceStatus.Invalid);
        f.Store.Writes.ShouldBeEmpty();
    }
}
