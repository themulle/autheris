using System.Text.Json;
using Autheris.Application.Audit;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance.Classification;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Protection;

/// <summary>The table protection write of <see cref="GovernanceDomainService"/>: authorization by writer kind, source from the caller, audit and cache rules.</summary>
[Trait("Category", "Security")]
public sealed class TableProtectionPrecedenceServiceTests
{
    private static readonly TenantId TenantA = ColumnClassificationFixture.TenantA;
    private static readonly string Dataset = ColumnClassificationFixture.Orders.ToString();

    private static TableProtectionWriteResult Applied(string? previousSource = "PROPOSAL", string[]? cleared = null, string[]? kept = null) =>
        new(ColumnWriteOutcome.Applied, new ObjectProtection(ProtectionClass.Confidential, null, previousSource), previousSource, cleared ?? [], kept ?? []);

    private static ColumnClassificationCaller Admin() => TableCallers.Manual(ColumnClassificationFixture.GovernanceAdmin());

    private static System.Text.Json.JsonElement Details(AuditLogEntry entry) => JsonDocument.Parse(entry.DetailsJson).RootElement.Clone();

    [Fact]
    public async Task Ingestion_cannot_lower_a_Secret_table()
    {
        var f = ColumnClassificationFixture.Create(tableClass: ProtectionClass.Secret);

        var result = await f.Domain.SetTableProtectionAsync(TableCallers.Dbt(TenantA), TenantA, Dataset, ProtectionClass.Confidential, null);

        result.Status.ShouldBe(DomainServiceStatus.Invalid);
        result.ErrorCode.ShouldBe("PROTECTION_SECRET_LOWERING_FORBIDDEN");
        result.ErrorMessage.ShouldBe("An automated sync cannot lower Secret protection.");
        f.Store.TableWrites.ShouldBeEmpty();
        f.Audits.Entries.ShouldBeEmpty();
        f.Invalidator.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Ingestion_lowering_a_manual_Secret_table_is_refused_not_skipped()
    {
        // The Secret guard runs before the store's source-precedence skip on purpose: an ingestion write that precedence would
        // have skipped on a manual Secret table is still refused (fail closed, same as the column path).
        var f = ColumnClassificationFixture.Create(tableClass: ProtectionClass.Secret);

        foreach (var dryRun in new[] { false, true })
        {
            var result = await f.Domain.SetTableProtectionAsync(TableCallers.Dbt(TenantA), TenantA, Dataset, ProtectionClass.Confidential, null, dryRun: dryRun);

            result.Status.ShouldBe(DomainServiceStatus.Invalid);
            result.ErrorCode.ShouldBe("PROTECTION_SECRET_LOWERING_FORBIDDEN");
        }

        f.Store.TableWrites.ShouldBeEmpty();
    }

    [Fact]
    public async Task Ingestion_cannot_lower_a_Secret_column_through_a_table_write()
    {
        // The column email has no override: it is Secret only because the table is. Lowering the table would drop it below Secret.
        var f = ColumnClassificationFixture.Create(tableClass: ProtectionClass.Secret);

        foreach (var dryRun in new[] { false, true })
        {
            var result = await f.Domain.SetTableProtectionAsync(TableCallers.Dbt(TenantA), TenantA, Dataset, ProtectionClass.Internal, null, dryRun);

            result.Status.ShouldBe(DomainServiceStatus.Invalid);
            result.ErrorCode.ShouldBe("PROTECTION_SECRET_LOWERING_FORBIDDEN");
        }

        f.Store.TableWrites.ShouldBeEmpty();
        f.Audits.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Ingestion_may_raise_a_table_to_Secret()
    {
        var f = ColumnClassificationFixture.Create(tableClass: ProtectionClass.Confidential);

        var result = await f.Domain.SetTableProtectionAsync(TableCallers.Dbt(TenantA), TenantA, Dataset, ProtectionClass.Secret, null);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        f.Store.TableWrites.ShouldHaveSingleItem().DeclaredClass.ShouldBe(ProtectionClass.Secret);
    }

    [Fact]
    public async Task Owner_can_lower_a_Secret_table()
    {
        var f = ColumnClassificationFixture.Create(tableClass: ProtectionClass.Secret);

        var result = await f.Domain.SetTableProtectionAsync(
            TableCallers.Manual(ColumnClassificationFixture.Owner()), TenantA, Dataset, ProtectionClass.Confidential, null);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        f.Store.TableWrites.ShouldHaveSingleItem().DeclaredClass.ShouldBe(ProtectionClass.Confidential);
    }

    [Fact]
    public async Task Skipped_NoAuditNoInvalidation()
    {
        var f = ColumnClassificationFixture.Create();
        f.Store.RespondTable = _ => new TableProtectionWriteResult(ColumnWriteOutcome.SkippedByPrecedence, new ObjectProtection(ProtectionClass.Confidential, null, "ADMIN"), "ADMIN", [], []);

        var result = await f.Domain.SetTableProtectionAsync(TableCallers.Dbt(TenantA), TenantA, Dataset, ProtectionClass.Internal, null);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        result.Value!.Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
        f.Audits.Entries.ShouldBeEmpty();
        f.Invalidator.Calls.ShouldBeEmpty();
        f.Commits.ShouldBe(1, "the unit completed, but nothing was audited or invalidated");
    }

    [Fact]
    public async Task Skipped_ReturnsBeforeEffective()
    {
        var f = ColumnClassificationFixture.Create(tableClass: ProtectionClass.Confidential);
        f.Store.RespondTable = _ => new TableProtectionWriteResult(ColumnWriteOutcome.SkippedByPrecedence, null, null, [], []);

        var result = await f.Domain.SetTableProtectionAsync(TableCallers.Dbt(TenantA), TenantA, Dataset, ProtectionClass.Public, null);

        result.Value!.Effective.TableClass.ShouldBe(ProtectionClass.Confidential, "a skipped write reports what is stored, not what was requested");
    }

    [Fact]
    public async Task Applied_AuditsSourceAndPreviousSource()
    {
        var f = ColumnClassificationFixture.Create();
        f.Store.RespondTable = _ => Applied("PROPOSAL", cleared: ["email"], kept: ["ssn"]);

        var result = await f.Domain.SetTableProtectionAsync(Admin(), TenantA, Dataset, ProtectionClass.Internal, null);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        var write = f.Store.TableWrites.ShouldHaveSingleItem();
        write.Source.ShouldBe(ClassificationSource.Admin);
        write.Actor.ShouldBe("S-1-GOV");
        write.DeclaredClass.ShouldBe(ProtectionClass.Internal);
        write.OwnSourceRemovalsOnly.ShouldBeFalse();
        write.DryRun.ShouldBeFalse();
        var entry = f.Audits.Entries.Single(e => e.EventType == AuditEventTypes.ProtectionClassChanged);
        var d = Details(entry);
        d.GetProperty("source").GetString().ShouldBe("ADMIN");
        d.GetProperty("previousSource").GetString().ShouldBe("PROPOSAL");
        d.GetProperty("precedence").GetString().ShouldBe("applied");
        d.GetProperty("clearedRedundantColumns").EnumerateArray().Select(x => x.GetString()).ShouldBe(["email"]);
        d.GetProperty("keptHigherRankedColumns").EnumerateArray().Select(x => x.GetString()).ShouldBe(["ssn"]);
        f.Invalidator.Calls.Count.ShouldBe(1);
    }

    [Fact]
    public async Task SourceOnlyChange_IsAudited()
    {
        var f = ColumnClassificationFixture.Create(tableClass: ProtectionClass.Confidential);
        f.Store.RespondTable = _ => Applied("ADMIN");

        var result = await f.Domain.SetTableProtectionAsync(
            TableCallers.Manual(ColumnClassificationFixture.Owner()), TenantA, Dataset, ProtectionClass.Confidential, null);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        var d = Details(f.Audits.Entries.Single(e => e.EventType == AuditEventTypes.ProtectionClassChanged));
        d.GetProperty("source").GetString().ShouldBe("OWNER");
        d.GetProperty("previousSource").GetString().ShouldBe("ADMIN");
    }

    [Fact]
    public async Task AppliedCleanupOnly_WritesProtectionAudit()
    {
        var f = ColumnClassificationFixture.Create(tableClass: ProtectionClass.Confidential);
        f.Store.RespondTable = _ => Applied("ADMIN", cleared: ["email"]);

        var result = await f.Domain.SetTableProtectionAsync(
            TableCallers.Manual(ColumnClassificationFixture.GovernanceAdmin()), TenantA, Dataset, ProtectionClass.Confidential, null);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        var d = Details(f.Audits.Entries.Single(e => e.EventType == AuditEventTypes.ProtectionClassChanged));
        d.GetProperty("clearedRedundantColumns").EnumerateArray().Select(x => x.GetString()).ShouldBe(["email"]);
    }

    [Fact]
    public async Task DryRun_NoAuditNoBump()
    {
        var f = ColumnClassificationFixture.Create();

        var result = await f.Domain.SetTableProtectionAsync(Admin(), TenantA, Dataset, ProtectionClass.Internal, null, dryRun: true);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        f.Store.TableWrites.ShouldHaveSingleItem().DryRun.ShouldBeTrue();
        f.Audits.Entries.ShouldBeEmpty();
        f.Invalidator.Calls.ShouldBeEmpty();
        f.Commits.ShouldBe(0, "a dry run never opens the atomic unit");
    }

    [Fact]
    public async Task Ingestion_SkipsCanClassify()
    {
        var f = ColumnClassificationFixture.Create();
        f.Store.RespondTable = _ => Applied("INGESTION");

        var result = await f.Domain.SetTableProtectionAsync(TableCallers.Dbt(TenantA), TenantA, Dataset, ProtectionClass.Internal, null);

        result.Status.ShouldBe(DomainServiceStatus.Ok);
        var write = f.Store.TableWrites.ShouldHaveSingleItem();
        write.Source.ShouldBe(ClassificationSource.Ingestion);
        write.Actor.ShouldBe("system:dbt-sync");
        write.OwnSourceRemovalsOnly.ShouldBeTrue();
        f.Audits.Entries.ShouldAllBe(e => e.ActorSid.Value == "system:dbt-sync");
    }

    [Fact]
    public async Task Manual_WithoutClassify_Forbidden()
    {
        var f = ColumnClassificationFixture.Create();

        var result = await f.Domain.SetTableProtectionAsync(TableCallers.Manual(ColumnClassificationFixture.Stranger()), TenantA, Dataset, ProtectionClass.Internal, null);

        result.Status.ShouldBe(DomainServiceStatus.Forbidden);
        f.Store.TableWrites.ShouldBeEmpty();
        f.Audits.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task ProductCaller_Throws()
    {
        var f = ColumnClassificationFixture.Create();

        await Should.ThrowAsync<ArgumentException>(() => f.Domain.SetTableProtectionAsync(
            ColumnClassificationCaller.Product(TenantA, new Sid("system:product-sync")), TenantA, Dataset, ProtectionClass.Internal, null));

        f.Store.TableWrites.ShouldBeEmpty();
        await f.Domains.DidNotReceiveWithAnyArgs().GetProtectionAsync(default, default, default);
    }

    [Fact]
    public async Task NoStore_FailsClosed()
    {
        var f = ColumnClassificationFixture.Create();
        var service = new GovernanceDomainService(
            f.Domains, f.Tables, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Common.Interfaces.IConsentRepository>(), f.Audit, f.Capabilities, timeProvider: f.Time);

        var result = await service.SetTableProtectionAsync(Admin(), TenantA, Dataset, ProtectionClass.Internal, null);

        result.Status.ShouldBe(DomainServiceStatus.Invalid);
        result.ErrorCode.ShouldBe("PROTECTION_WRITE_UNAVAILABLE");
        f.Audits.Entries.ShouldBeEmpty();
        await f.Domains.DidNotReceiveWithAnyArgs().SetTableProtectionAsync(default, default, default!, default, default, default);
    }

    [Fact]
    public async Task NonManualWrite_NullMask_PreservesStoredMask()
    {
        var f = ColumnClassificationFixture.Create();
        f.Domains.GetProtectionAsync(Arg.Any<TenantId>(), f.TableId, Arg.Any<CancellationToken>())
            .Returns(((ObjectProtection?)new ObjectProtection(ProtectionClass.Confidential, "PII", "ADMIN"), (IReadOnlyDictionary<string, ObjectProtection>)new Dictionary<string, ObjectProtection>()));

        await f.Domain.SetTableProtectionAsync(TableCallers.Dbt(TenantA), TenantA, Dataset, ProtectionClass.Secret, null);
        await f.Domain.SetTableProtectionAsync(
            ColumnClassificationCaller.ApprovedProposal(ColumnClassificationFixture.GovernanceAdmin()), TenantA, Dataset, ProtectionClass.Secret, null);
        await f.Domain.SetTableProtectionAsync(Admin(), TenantA, Dataset, ProtectionClass.Secret, null);

        f.Store.TableWrites.Count.ShouldBe(3);
        f.Store.TableWrites[0].Protection.MaskCategory.ShouldBe("PII", "ingestion never lowers masking");
        f.Store.TableWrites[1].Protection.MaskCategory.ShouldBe("PII", "a proposal never lowers masking");
        f.Store.TableWrites[2].Protection.MaskCategory.ShouldBeNull("only a manual writer may clear the mask");
    }

    [Fact]
    public async Task AuditFailure_RollsBackWrite()
    {
        var f = ColumnClassificationFixture.Create(audit: new InMemoryAuditWriter(new AuditUnavailableException("worm audit down"), throwOnAllWrites: true));
        f.Store.RespondTable = _ => Applied();

        await Should.ThrowAsync<AuditUnavailableException>(() => f.Domain.SetTableProtectionAsync(Admin(), TenantA, Dataset, ProtectionClass.Internal, null));

        f.Commits.ShouldBe(0, "the store call and the audit share one atomic unit, so an audit failure rolls the write back");
        f.Invalidator.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task UnknownTable_IsNotFound_WithoutWrite()
    {
        var f = ColumnClassificationFixture.Create();

        var result = await f.Domain.SetTableProtectionAsync(Admin(), TenantA, "crm.public.missing", ProtectionClass.Internal, null);

        result.Status.ShouldBe(DomainServiceStatus.NotFound);
        f.Store.TableWrites.ShouldBeEmpty();
    }

    [Fact]
    public async Task StoreReportsMissingTable_IsNotFound_NoAudit()
    {
        var f = ColumnClassificationFixture.Create();
        f.Store.RespondTable = _ => TableProtectionWriteResult.NotFound;

        var result = await f.Domain.SetTableProtectionAsync(Admin(), TenantA, Dataset, ProtectionClass.Internal, null);

        result.Status.ShouldBe(DomainServiceStatus.NotFound);
        f.Audits.Entries.ShouldBeEmpty();
    }
}
