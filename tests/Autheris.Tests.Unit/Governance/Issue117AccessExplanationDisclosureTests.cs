using Autheris.Application.Governance.Ownership;
using Autheris.Tests.Unit.TestSupport;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance;

/// <summary>Issue #117: the access explanation must not disclose hidden tables, their columns or row filter SQL.</summary>
public sealed class Issue117AccessExplanationDisclosureTests
{
    private static readonly TableIdentifier Denied = new("default", "public", "secret");
    private static readonly TableIdentifier Unknown = new("default", "public", "missing");
    private const string FilterSql = "cost_center IN ('4711','4712')";

    private sealed record Fixture(
        EffectiveAccessExplanationService Service,
        IContainerOwnership Ownership,
        IConsentResolutionService Resolution);

    private static ClaimsPrincipal User(params Claim[] extra) =>
        new(new ClaimsIdentity(
            [DefaultTenantCaller.Claim, new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER"), .. extra],
            "test"));

    private static TableMetadata Meta() => new()
    {
        Identifier = Denied,
        Table = new Table(),
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "salary", DataType = "int" }
        ]
    };

    private static Fixture Create(TableAccessDecision decision, bool owner = false)
    {
        var tableRepo = Substitute.For<ITableMetadataRepository>();
        tableRepo.GetTableMetadataAsync(Denied, Arg.Any<CancellationToken>()).Returns(Meta());
        tableRepo.GetTableMetadataAsync(Unknown, Arg.Any<CancellationToken>()).Returns((TableMetadata?)null);

        var consentRepo = Substitute.For<IConsentRepository>();
        consentRepo.GetActiveConsentsForSubjectsAsync(default!, default, default, default, default)
            .ReturnsForAnyArgs(Task.FromResult<IReadOnlyList<Consent>>(Array.Empty<Consent>()));
        consentRepo.GetAllActiveConsentsForSubjectsAsync(default!, default, default, default, default)
            .ReturnsForAnyArgs(Task.FromResult<IReadOnlyList<Consent>>(Array.Empty<Consent>()));

        var resolution = Substitute.For<IConsentResolutionService>();
        resolution.ResolveAccess(
                Arg.Any<Sid>(), Arg.Any<IReadOnlySet<Sid>>(), Arg.Any<IReadOnlySet<string>>(), Arg.Any<TableIdentifier>(),
                Arg.Any<IReadOnlyList<Consent>>(), Arg.Any<DatabaseDialect>(), Arg.Any<IReadOnlySet<Sid>?>(), Arg.Any<IReadOnlySet<string>?>())
            .Returns(decision);

        var ownership = Substitute.For<IContainerOwnership>();
        ownership.IsAuthorizedApproverForTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>())
            .Returns(owner);

        return new Fixture(new EffectiveAccessExplanationService(tableRepo, consentRepo, resolution, ownership, Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions { Tenancy = new Autheris.Domain.Options.TenancyOptions { DefaultTenantId = "default-tenant" } }), traceBuilder: new Autheris.Application.Policy.Explain.DecisionTraceBuilder()), ownership, resolution);
    }

    private static TableAccessDecision DeniedDecision() => TableAccessDecision.Denied(Denied, "No active allow consent.");

    private static TableAccessDecision AllowedWithFilter() => TableAccessDecision.Allowed(
        Denied,
        new Dictionary<string, ColumnAccessLevel>
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["salary"] = ColumnAccessLevel.Deny
        },
        rowFilterSql: FilterSql,
        hasUnconstrainedColumnAllow: false);

    [Fact]
    public async Task UnknownAndHiddenDeniedTable_AreIndistinguishable_WithoutColumns()
    {
        var f = Create(DeniedDecision());
        var user = User();

        var unknown = await f.Service.ExplainMyAccessAsync(user, Unknown);
        var hidden = await f.Service.ExplainMyAccessAsync(user, Denied);

        hidden.Decision.ShouldBe(unknown.Decision);
        hidden.ConsentDescription.ShouldBe(unknown.ConsentDescription);
        hidden.ConsentDescription.ShouldBe("Table not found in catalog.");
        hidden.AllowedColumns.ShouldBeEmpty();
        hidden.MaskedColumns.ShouldBeEmpty();
        hidden.DeniedColumns.ShouldBeEmpty();
        hidden.ActiveRowFilters.ShouldBeEmpty();
        hidden.ValidTo.ShouldBeNull();
    }

    [Fact]
    public async Task DeniedTable_VisibleThroughConsent_StillListsColumnsAlreadyVisibleThere()
    {
        // Issue #111: this service is a DataAccess surface (no persisted tier); the table is discoverable through an Allow consent whose
        // resolved decision is denied for another reason (here the mocked resolver).
        var tableRepo = Substitute.For<ITableMetadataRepository>();
        tableRepo.GetTableMetadataAsync(Denied, Arg.Any<CancellationToken>()).Returns(Meta());
        var consentRepo = Substitute.For<IConsentRepository>();
        consentRepo.GetActiveConsentsForSubjectsAsync(default!, default, default, default, default)
            .ReturnsForAnyArgs(Task.FromResult<IReadOnlyList<Consent>>(Array.Empty<Consent>()));
        var visibilityConsent = new Consent
        {
            TableIdentifier = Denied,
            TenantId = Autheris.Tests.Common.TestTenants.Default,
            Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1)
        };
        consentRepo.GetAllActiveConsentsForSubjectsAsync(default!, default, default, default, default)
            .ReturnsForAnyArgs(Task.FromResult<IReadOnlyList<Consent>>([visibilityConsent]));
        var resolution = Substitute.For<IConsentResolutionService>();
        resolution.ResolveAccess(
                Arg.Any<Sid>(), Arg.Any<IReadOnlySet<Sid>>(), Arg.Any<IReadOnlySet<string>>(), Arg.Any<TableIdentifier>(),
                Arg.Any<IReadOnlyList<Consent>>(), Arg.Any<DatabaseDialect>(), Arg.Any<IReadOnlySet<Sid>?>(), Arg.Any<IReadOnlySet<string>?>())
            .Returns(DeniedDecision());

        // The principal has no tenant claim: it belongs to the default tenant (the legacy tenant of the Mode=Single bridge).
        var service = new EffectiveAccessExplanationService(
            tableRepo, consentRepo, resolution, gatewayOptions: Microsoft.Extensions.Options.Options.Create(
                new Autheris.Domain.Options.GatewayOptions { Tenancy = new Autheris.Domain.Options.TenancyOptions { DefaultTenantId = "default-tenant" } }),
                traceBuilder: new Autheris.Application.Policy.Explain.DecisionTraceBuilder());
        var result = await service.ExplainMyAccessAsync(User(), Denied);

        result.Decision.ShouldBe("DENIED");
        result.ConsentDescription.ShouldNotBe("Table not found in catalog.");
        result.DeniedColumns.ShouldBe(["id", "salary"]);
    }

    [Fact]
    public async Task NormalUser_GetsNoSql_InActiveRowFilters()
    {
        var f = Create(AllowedWithFilter());

        var result = await f.Service.ExplainMyAccessAsync(User(), Denied);

        result.Decision.ShouldBe("ALLOWED");
        result.ActiveRowFilters.ShouldNotBeEmpty();
        result.ActiveRowFilters.ShouldNotContain(x => x.Contains("4711") || x.Contains("cost_center"));
        result.AllowedColumns.ShouldBe(["id"]);
    }

    [Fact]
    public async Task OwnerOrDelegate_SeesFilterDefinition()
    {
        // IsAuthorizedApproverForTableAsync covers both the data owner and an active delegate.
        var f = Create(AllowedWithFilter(), owner: true);

        var result = await f.Service.ExplainMyAccessAsync(User(), Denied);

        result.ActiveRowFilters.ShouldBe([FilterSql]);
        await f.Ownership.Received(1).IsAuthorizedApproverForTableAsync(Denied, Arg.Any<Sid>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task GovernanceAdmin_SeesFilterDefinition()
    {
        var f = Create(AllowedWithFilter());

        var result = await f.Service.ExplainMyAccessAsync(User(new Claim(ClaimTypes.Role, "GovernanceAdmin")), Denied);

        result.ActiveRowFilters.ShouldBe([FilterSql]);
    }

    private static ClaimsPrincipal ReadOnlyUser(params Claim[] extra)
    {
        var identity = new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER"), .. extra], "test");
        TokenAccessScope.MarkReadOnly(identity);
        return new ClaimsPrincipal(identity);
    }

    private static TableAccessDecision AllowedWithFilterForRestrictedScope() => AllowedWithFilter() with
    {
        ScopeClearance = new RestrictedScopeClearance(
            new HashSet<string>(["Agent.Read"], StringComparer.OrdinalIgnoreCase),
            new HashSet<string>(StringComparer.OrdinalIgnoreCase))
    };

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue708_OwnerWithReadOnlyToken_GetsNoSql()
    {
        var f = Create(AllowedWithFilter(), owner: true);

        var result = await f.Service.ExplainMyAccessAsync(ReadOnlyUser(), Denied);

        result.ActiveRowFilters.ShouldBe([EffectiveAccessExplanationService.RowFilterDescription]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue708_GovernanceAdminWithReadOnlyToken_GetsNoSql()
    {
        var f = Create(AllowedWithFilter());

        var result = await f.Service.ExplainMyAccessAsync(ReadOnlyUser(new Claim(ClaimTypes.Role, "GovernanceAdmin")), Denied);

        result.ActiveRowFilters.ShouldBe([EffectiveAccessExplanationService.RowFilterDescription]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue708_OwnerWithRestrictedScope_GetsNoSql()
    {
        var f = Create(AllowedWithFilterForRestrictedScope(), owner: true);

        var result = await f.Service.ExplainMyAccessAsync(User(), Denied);

        result.ActiveRowFilters.ShouldBe([EffectiveAccessExplanationService.RowFilterDescription]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue708_ForgedReadOnlyClaim_DoesNotChangeOwnerView()
    {
        // The marker counts only with the gateway issuer; a token-supplied look-alike is ignored (owner keeps the definition).
        var f = Create(AllowedWithFilter(), owner: true);

        var result = await f.Service.ExplainMyAccessAsync(User(new Claim(TokenAccessScope.ClaimType, TokenAccessScope.ReadOnlyValue)), Denied);

        result.ActiveRowFilters.ShouldBe([FilterSql]);
    }

    [Fact]
    public async Task OwnershipLookupFailure_FailsClosed_NoSql()
    {
        var f = Create(AllowedWithFilter());
        f.Ownership.IsAuthorizedApproverForTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>())
            .Returns<Task<bool>>(_ => throw new InvalidOperationException("db down"));

        var result = await f.Service.ExplainMyAccessAsync(User(), Denied);

        result.ActiveRowFilters.ShouldNotContain(FilterSql);
    }

    [Fact]
    public async Task GovernanceAdmin_ForDeniedTable_StillSeesTable()
    {
        var f = Create(DeniedDecision());

        var result = await f.Service.ExplainMyAccessAsync(User(new Claim(ClaimTypes.Role, "GovernanceAdmin")), Denied);

        result.ConsentDescription.ShouldNotBe("Table not found in catalog.");
        result.DeniedColumns.ShouldBe(["id", "salary"]);
    }
}
