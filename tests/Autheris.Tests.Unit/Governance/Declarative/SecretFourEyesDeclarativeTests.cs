using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Declarative;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Declarative;

/// <summary>
/// Issue #1121: a declarative grant has one decider (the Data Governance apply or the one confirmation of an IT proposal), so it cannot carry the
/// two distinct approvals a grant on secret data needs. An Allow on a secret target is refused on every declarative path; it is requested through
/// the permission request engine instead.
/// </summary>
[Trait("Category", "Security")]
public sealed class SecretFourEyesDeclarativeTests
{
    private const string ItSid = "S-1-5-21-IT-ADMIN";
    private const string DgSid = "S-1-5-21-DG-ADMIN";
    private const string Justification = "quarterly analytics access";
    private static readonly DateTimeOffset ValidUntil = DateTimeOffset.UtcNow.AddDays(30);

    private readonly FakeConsentRepository _consents = new();
    private readonly InMemoryManifestProposalRepository _proposals = new();
    private readonly InMemoryAuditWriter _audit = new();
    private readonly FakeTimeProvider _time = new(DateTimeOffset.UtcNow);
    private readonly HashSet<string> _secretTables = new(StringComparer.OrdinalIgnoreCase) { "payroll" };
    private readonly HashSet<string> _secretColumnTables = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _foreignTables = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _inactiveTables = new(StringComparer.OrdinalIgnoreCase);

    private static ClaimsPrincipal Caller(string sid, string role) => new(new ClaimsIdentity(
        [DefaultTenantCaller.Claim, new Claim(ClaimTypes.PrimarySid, sid), new Claim(ClaimTypes.Role, role)], "test"));

    private static ClaimsPrincipal It() => Caller(ItSid, "TenantAdmin");

    private static ClaimsPrincipal Dg() => Caller(DgSid, "GovernanceAdmin");

    private ITableMetadataRepository Tables()
    {
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                var requested = ci.Arg<TableIdentifier>();
                return new TableMetadata
                {
                    // Like the catalog repository: the lookup is case-insensitive, Identifier echoes the requested identifier and only the
                    // table row carries the stored names. The reported target is the stored one, never the request text.
                    Table = new Table
                    {
                        Id = Guid.NewGuid(),
                        IsActive = !_inactiveTables.Contains(requested.TableName),
                        SourceName = requested.Domain.ToLowerInvariant(),
                        SchemaName = requested.Schema.ToLowerInvariant(),
                        TableName = requested.TableName.ToLowerInvariant()
                    },
                    Identifier = requested,
                    OwnerTenantId = _foreignTables.Contains(requested.TableName) ? "other-tenant" : null,
                    Columns = [new TableColumn { ColumnName = "id" }]
                };
            });
        return repo;
    }

    private IProtectionSnapshotProvider Protection() => NullFake.Create<IProtectionSnapshotProvider>((_, args) =>
    {
        var table = (TableIdentifier)args![1]!;
        var tableClass = _secretTables.Contains(table.TableName) ? ProtectionClass.Secret : ProtectionClass.Internal;
        var columns = new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase);
        if (_secretColumnTables.Contains(table.TableName))
        {
            columns["salary"] = new ColumnProtection(ProtectionClass.Secret, null);
        }

        return new ValueTask<EffectiveProtection>(new EffectiveProtection(
            new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), null, tableClass, tableClass, null, columns, default));
    });

    private DeclarativeConsentApplyService Planner() =>
        new(Tables(), _consents, Substitute.For<IAuditLogRepository>(), protectionProvider: Protection());

    private ManifestProposalService Proposals(DeclarativeConsentApplyService planner) => new(planner, _proposals, _audit, timeProvider: _time);

    private static DeclarativeConsentPolicy Policy(string table, string effect = "Allow", string grantee = "S-1-5-21-GROUP-A") =>
        new("default", "sales", table, "Group", grantee, effect, Description: Justification, ValidUntil: ValidUntil);

    private static void ShouldNameOnlyViolation(GrantPolicyViolationException ex, int policyIndex, string target)
    {
        ex.ErrorCode.ShouldBe(GrantErrorCodes.SecretRequiresFourEyes);
        ex.PolicyIndex.ShouldBe(policyIndex);
        ex.Target.ShouldBe(target);
        ex.ViolationsTruncated.ShouldBeFalse();
        ex.Violations.ShouldHaveSingleItem().ShouldBe(new DeclarativeGrantViolation(policyIndex, target, GrantErrorCodes.SecretRequiresFourEyes));
    }

    private static DeclarativeConsentManifest Manifest(params DeclarativeConsentPolicy[] policies) => new("1", policies, Name: "analytics");

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Data_governance_apply_of_a_secret_grant_is_refused(bool dryRun)
    {
        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() =>
            Planner().ApplyManifestAsync(Dg(), Manifest(Policy("orders"), Policy("payroll")), dryRun));

        ex.ErrorCode.ShouldBe(GrantErrorCodes.SecretRequiresFourEyes);
        _consents.ReplaceCalls.ShouldBe(0);
    }

    [Fact]
    public async Task A_secret_column_makes_the_table_secret_for_the_manifest()
    {
        _secretColumnTables.Add("customers");

        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() => Planner().ApplyManifestAsync(Dg(), Manifest(Policy("customers"))));

        ex.ErrorCode.ShouldBe(GrantErrorCodes.SecretRequiresFourEyes);
        _consents.ReplaceCalls.ShouldBe(0);
    }

    [Fact]
    public async Task A_deny_on_secret_data_only_restricts_and_stays_allowed()
    {
        var result = await Planner().ApplyManifestAsync(Dg(), Manifest(Policy("payroll", effect: "Deny")));

        result.Applied.ShouldBe(1);
    }

    [Fact]
    public async Task Non_secret_manifest_still_applies_with_one_decision()
    {
        var result = await Planner().ApplyManifestAsync(Dg(), Manifest(Policy("orders")));

        result.Applied.ShouldBe(1);
        _consents.ReplaceCalls.ShouldBe(1);
    }

    [Fact]
    public async Task It_proposal_with_a_secret_grant_is_refused_at_submit()
    {
        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() => Proposals(Planner()).SubmitAsync(It(), Manifest(Policy("payroll"))));

        ex.ErrorCode.ShouldBe(GrantErrorCodes.SecretRequiresFourEyes);
        _proposals.Count.ShouldBe(0);
    }

    [Fact]
    public async Task Confirming_a_proposal_whose_table_became_secret_is_refused_and_applies_nothing()
    {
        var planner = Planner();
        var sut = Proposals(planner);
        var proposal = await sut.SubmitAsync(It(), Manifest(Policy("ledger")));
        _secretTables.Add("ledger");

        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() => sut.ConfirmAsync(Dg(), proposal.Id));

        ex.ErrorCode.ShouldBe(GrantErrorCodes.SecretRequiresFourEyes);
        _consents.ReplaceCalls.ShouldBe(0);
        _proposals.Single(proposal.Id).Status.ShouldBe(ManifestProposalStatus.Pending);
    }

    [Fact]
    public async Task Dry_run_lists_every_secret_policy_with_index_and_catalog_target()
    {
        _secretTables.Add("ledger");
        _secretColumnTables.Add("customers");

        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() => Planner().ApplyManifestAsync(
            Dg(),
            Manifest(Policy("orders"), Policy("PAYROLL"), Policy("payroll", effect: "Deny", grantee: "S-1-5-21-GROUP-B"), Policy("ledger"), Policy("customers")),
            dryRun: true));

        ex.ErrorCode.ShouldBe(GrantErrorCodes.SecretRequiresFourEyes);
        ex.PolicyIndex.ShouldBe(1);
        ex.Target.ShouldBe("default.sales.payroll");
        ex.ViolationsTruncated.ShouldBeFalse();
        ex.Violations.ShouldBe(
        [
            new DeclarativeGrantViolation(1, "default.sales.payroll", GrantErrorCodes.SecretRequiresFourEyes),
            new DeclarativeGrantViolation(3, "default.sales.ledger", GrantErrorCodes.SecretRequiresFourEyes),
            new DeclarativeGrantViolation(4, "default.sales.customers", GrantErrorCodes.SecretRequiresFourEyes)
        ]);
        _consents.ReplaceCalls.ShouldBe(0);
    }

    [Fact]
    public async Task Apply_with_secret_policies_is_refused_and_writes_nothing()
    {
        _secretTables.Add("ledger");

        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() =>
            Planner().ApplyManifestAsync(Dg(), Manifest(Policy("ledger"), Policy("orders"), Policy("payroll"))));

        ex.ErrorCode.ShouldBe(GrantErrorCodes.SecretRequiresFourEyes);
        ex.PolicyIndex.ShouldBe(0);
        ex.Target.ShouldBe("default.sales.ledger");
        ex.Violations.Select(v => v.PolicyIndex).ShouldBe([0, 2]);
        _consents.ReplaceCalls.ShouldBe(0);
    }

    [Fact]
    public async Task A_refusal_before_the_first_secret_policy_still_wins()
    {
        // The invalid effect comes first in manifest order: it is answered as before, the secret check does not take precedence.
        await Should.ThrowAsync<ArgumentException>(() =>
            Planner().ApplyManifestAsync(Dg(), Manifest(Policy("orders", effect: "Maybe"), Policy("payroll")), dryRun: true));
    }

    [Fact]
    public async Task Later_refusals_of_other_rules_do_not_hide_the_secret_list()
    {
        // After the first secret policy only the secret check runs, so the list stays complete and the first refusal in manifest order wins.
        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() => Planner().ApplyManifestAsync(
            Dg(),
            Manifest(Policy("payroll"), Policy("orders", effect: "Maybe"), Policy("refunds", grantee: DgSid), Policy("PAYROLL", grantee: "S-1-5-21-GROUP-B")),
            dryRun: true));

        ex.ErrorCode.ShouldBe(GrantErrorCodes.SecretRequiresFourEyes);
        ex.Violations.Select(v => v.PolicyIndex).ShouldBe([0, 3]);
    }

    [Fact]
    public async Task Foreign_tenant_or_inactive_secret_table_is_never_reported()
    {
        _secretTables.Add("foreign_payroll");
        _secretTables.Add("retired_payroll");
        _foreignTables.Add("foreign_payroll");
        _inactiveTables.Add("retired_payroll");

        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() => Planner().ApplyManifestAsync(
            Dg(),
            Manifest(Policy("foreign_payroll"), Policy("retired_payroll"), Policy("payroll")),
            dryRun: true));

        ShouldNameOnlyViolation(ex, 2, "default.sales.payroll");

        // Without an own secret table the same manifest is a plain dry run: the foreign and inactive tables are skipped, not named.
        _secretTables.Remove("payroll");
        var result = await Planner().ApplyManifestAsync(Dg(), Manifest(Policy("foreign_payroll"), Policy("retired_payroll"), Policy("payroll")), dryRun: true);
        result.Applied.ShouldBe(1);
    }

    [Fact]
    public async Task Violation_list_is_capped_and_flagged_truncated()
    {
        var count = SecretFourEyesRule.MaxReportedViolations + 5;
        var policies = Enumerable.Range(0, count).Select(i => Policy($"secret_{i}")).ToArray();
        for (var i = 0; i < count; i++)
        {
            _secretTables.Add($"secret_{i}");
        }

        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() => Planner().ApplyManifestAsync(Dg(), Manifest(policies), dryRun: true));

        ex.Violations.Count.ShouldBe(SecretFourEyesRule.MaxReportedViolations);
        ex.ViolationsTruncated.ShouldBeTrue();
        ex.Violations[^1].PolicyIndex.ShouldBe(SecretFourEyesRule.MaxReportedViolations - 1);
        _consents.ReplaceCalls.ShouldBe(0);
    }

    [Fact]
    public async Task Secret_refusal_on_proposal_submit_names_policy_and_target()
    {
        var sut = Proposals(Planner());

        var submit = await Should.ThrowAsync<GrantPolicyViolationException>(() => sut.SubmitAsync(It(), Manifest(Policy("orders"), Policy("payroll"))));
        var preview = await Should.ThrowAsync<GrantPolicyViolationException>(() => sut.PreviewAsync(It(), Manifest(Policy("orders"), Policy("payroll"))));

        ShouldNameOnlyViolation(submit, 1, "default.sales.payroll");
        ShouldNameOnlyViolation(preview, 1, "default.sales.payroll");
        _proposals.Count.ShouldBe(0);
    }

    [Fact]
    public async Task Secret_refusal_on_confirm_names_policy_and_target_and_keeps_proposal_pending()
    {
        var sut = Proposals(Planner());
        var proposal = await sut.SubmitAsync(It(), Manifest(Policy("orders"), Policy("ledger")));
        _secretTables.Add("ledger");

        var ex = await Should.ThrowAsync<GrantPolicyViolationException>(() => sut.ConfirmAsync(Dg(), proposal.Id));

        ShouldNameOnlyViolation(ex, 1, "default.sales.ledger");
        _consents.ReplaceCalls.ShouldBe(0);
        _proposals.Single(proposal.Id).Status.ShouldBe(ManifestProposalStatus.Pending);
    }
}
