namespace Autheris.Tests.Unit.Governance.Domains;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// <c>?dryRun=true</c> on the governance domain writes (update, owner group, table assignment): the same authorization, version rule and
/// validation as the write, the document the write would answer, and no store write or audit entry.
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernanceDomainDryRunTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 9, 0, 0, TimeSpan.Zero);
    private static readonly Guid DomainId = Guid.Parse("eeeeeeee-0000-0000-0000-000000001619");

    private static readonly GovernanceDomain Stored = new(
        DomainId, TenantA, "Sales", null, null, new Sid("S-1-5-21-1-2-3-512"), ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, false, 3, Now, Now);

    private static (GovernanceDomainService Service, List<string> Calls, InMemoryAuditWriter Audit) Build(bool governance)
    {
        var calls = new List<string>();
        var repo = NullFake.Create<IGovernanceDomainRepository>((method, _) =>
        {
            calls.Add(method.Name);
            return method.Name == nameof(IGovernanceDomainRepository.GetAsync) ? Task.FromResult<GovernanceDomain?>(Stored) : NullFake.UseDefault;
        });
        var audit = new InMemoryAuditWriter();
        var service = new GovernanceDomainService(
            repo,
            new InMemoryTableMetadataRepository(),
            NullFake.Create<IConsentRepository>(),
            audit,
            new FixedCapabilities(governance),
            timeProvider: new FakeTimeProvider(Now),
            columnStore: new LegacyRepositoryTableStore(repo));
        return (service, calls, audit);
    }

    private static SecurityPrincipalContext Caller() => new()
    {
        UserSid = new Sid("user:gov"),
        ResolvedTenant = TenantA,
        GroupSids = new HashSet<Sid>(),
        TenantRoles = new HashSet<string>(["GovernanceAdmin"], StringComparer.OrdinalIgnoreCase),
        ClusterRoles = new HashSet<string>(),
        AuthenticationScheme = "Bearer",
        IsAuthenticated = true,
        Principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("tenant_id", TenantA.Value)], "Bearer"))
    };

    private static readonly string[] WriteMethods =
    [
        nameof(IGovernanceDomainRepository.UpsertAsync),
        nameof(IGovernanceDomainRepository.AssignTablesAsync)
    ];

    [Fact]
    public async Task DryRun_writes_nothing_and_needs_same_authorization()
    {
        var (service, calls, audit) = Build(governance: true);
        var input = new UpdateGovernanceDomainInput("Sales EU", null, null, null, null);

        var update = await service.UpdateDomainAsync(Caller(), TenantA, DomainId, Stored.Version, input, dryRun: true);
        var owner = await service.AssignOwnerGroupAsync(Caller(), TenantA, DomainId, "S-1-5-21-1-2-3-999", Stored.Version, dryRun: true);
        var tables = await service.AssignTablesAsync(Caller(), TenantA, DomainId, tableIds: [], datasets: null, dryRun: true);

        update.Status.ShouldBe(DomainServiceStatus.Ok);
        update.Value!.Name.ShouldBe("Sales EU");
        update.Value.Version.ShouldBe(Stored.Version);
        owner.Status.ShouldBe(DomainServiceStatus.Ok);
        owner.Value!.OwnerGroupSid!.Value.Value.ShouldBe("S-1-5-21-1-2-3-999");
        tables.Status.ShouldBe(DomainServiceStatus.Ok);
        calls.ShouldNotContain(m => Array.IndexOf(WriteMethods, m) >= 0);
        audit.Entries.ShouldBeEmpty();

        var (denied, deniedCalls, _) = Build(governance: false);
        (await denied.UpdateDomainAsync(Caller(), TenantA, DomainId, Stored.Version, input, dryRun: true)).Status.ShouldBe(DomainServiceStatus.Forbidden);
        (await denied.AssignOwnerGroupAsync(Caller(), TenantA, DomainId, "S-1-5-21-1-2-3-999", null, dryRun: true)).Status.ShouldBe(DomainServiceStatus.Forbidden);
        deniedCalls.ShouldNotContain(m => Array.IndexOf(WriteMethods, m) >= 0);
    }

    [Fact]
    public async Task DryRun_applies_the_version_rule_with_the_one_412_code()
    {
        var (service, calls, _) = Build(governance: true);

        var stale = await service.UpdateDomainAsync(
            Caller(), TenantA, DomainId, Stored.Version + 5, new UpdateGovernanceDomainInput("Sales EU", null, null, null, null), dryRun: true);

        stale.Status.ShouldBe(DomainServiceStatus.VersionMismatch);
        stale.ErrorCode.ShouldBe("PRECONDITION_FAILED");
        calls.ShouldNotContain(nameof(IGovernanceDomainRepository.UpsertAsync));
    }

    [Fact]
    public async Task DryRun_etag_is_the_stored_row_etag_and_the_prospective_one_is_stale()
    {
        var (service, _, _) = Build(governance: true);
        var input = new UpdateGovernanceDomainInput("Sales EU", null, null, null, null);

        // GOV-3: the version (the ETag) of a dry run is the stored row's, never the prospective version + 1.
        var update = await service.UpdateDomainAsync(Caller(), TenantA, DomainId, Stored.Version, input, dryRun: true);
        var owner = await service.AssignOwnerGroupAsync(Caller(), TenantA, DomainId, "S-1-5-21-1-2-3-999", Stored.Version, dryRun: true);
        update.Value!.Version.ShouldBe(Stored.Version);
        owner.Value!.Version.ShouldBe(Stored.Version);

        // The dry-run tag passes the precondition while the row is unchanged; a never-stored version + 1 is stale.
        (await service.UpdateDomainAsync(Caller(), TenantA, DomainId, update.Value.Version, input, dryRun: true)).Status.ShouldBe(DomainServiceStatus.Ok);
        (await service.UpdateDomainAsync(Caller(), TenantA, DomainId, Stored.Version + 1, input, dryRun: true)).Status.ShouldBe(DomainServiceStatus.VersionMismatch);
        (await service.AssignOwnerGroupAsync(Caller(), TenantA, DomainId, "S-1-5-21-1-2-3-999", Stored.Version + 1, dryRun: true)).Status
            .ShouldBe(DomainServiceStatus.VersionMismatch);
    }

    private sealed class FixedCapabilities(bool governance) : IGovernanceCapabilities
    {
        public bool IsGovernance(ClaimsPrincipal? principal, TenantId tenant) => governance;
        public bool IsItAdmin(ClaimsPrincipal? principal, TenantId tenant) => false;
        public ValueTask<bool> IsOwnerMemberAsync(SecurityPrincipalContext caller, ContainerRef container, CancellationToken ct = default) => ValueTask.FromResult(false);
        public ValueTask<bool> CanClassifyAsync(SecurityPrincipalContext caller, ContainerRef container, TenantId tenant, CancellationToken ct = default) => ValueTask.FromResult(false);
        public bool CanEditPolicy(ClaimsPrincipal? principal, TenantId tenant) => false;
    }
}
