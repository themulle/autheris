#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Security;
using NSubstitute;

/// <summary>Wires a <see cref="GrantListService"/> over fakes and records every consent store query.</summary>
internal sealed class GrantListHarness
{
    public static readonly TenantId TenantA = new("tenant-a");
    public static readonly Guid SalesDomain = Guid.NewGuid();
    public static readonly Sid SalesOwners = new("group:S-1-5-21-SALES-OWNERS");
    public static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    public static readonly TableIdentifier Payroll = new("hr", "dbo", "payroll");
    public static readonly TableIdentifier Missing = new("none", "dbo", "missing");
    public static readonly TableIdentifier ForeignTenantTable = new("other", "dbo", "tenantb");
    public static readonly TableIdentifier HiddenTable = new("hidden", "dbo", "secret");

    private readonly HashSet<TableIdentifier> _approverFor = [];
    private readonly HashSet<Guid> _domains = [SalesDomain];

    public GrantListHarness(IDeputyAuthority? deputies = null)
    {
        Tables.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>()).Returns(call =>
        {
            var id = call.Arg<TableIdentifier>();
            return Task.FromResult<TableMetadata?>(id.Equals(Missing) ? null : Meta(id, id.Equals(ForeignTenantTable) ? "tenant-b" : "tenant-a"));
        });
        Visibility.FindVisibleAsync(Arg.Any<CatalogCaller>(), Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>()).Returns(call =>
        {
            var id = call.Arg<TableIdentifier>();
            return new ValueTask<CatalogVisibleRow?>(id.Equals(HiddenTable) ? null : new CatalogVisibleRow(Meta(id, "tenant-a"), CatalogOutputShape.Full));
        });
        Owners.IsAuthorizedApproverForTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>()).Returns(call =>
        {
            if (OwnerLookupThrows)
            {
                throw new InvalidOperationException("owner lookup unavailable");
            }

            return Task.FromResult(_approverFor.Contains(call.Arg<TableIdentifier>()));
        });
        Consents.GetConsentPageAsync(Arg.Any<ConsentPageQuery>(), Arg.Any<CancellationToken>()).Returns(call =>
        {
            Queries.Add(call.Arg<ConsentPageQuery>());
            return Task.FromResult(new ConsentPage([], null));
        });

        var domainRepo = NullFake.Create<IGovernanceDomainRepository>((m, args) =>
        {
            if (m.Name == nameof(IGovernanceDomainRepository.GetAsync))
            {
                var id = (Guid)args![1]!;
                return Task.FromResult<GovernanceDomain?>(_domains.Contains(id)
                    ? new GovernanceDomain(id, TenantA, "Domain", null, null, SalesOwners, ProtectionClass.Confidential, CatalogVisibilityMode.Open, false, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch)
                    : null);
            }

            return NullFake.UseDefault;
        });
        var caps = new GovernanceCapabilities(domainRepository: domainRepo);
        var inbox = new PermissionInboxService(
            NullFake.Create<IConsentApprovalRepository>(),
            NullFake.Create<IConsentRepository>(),
            new ApproverResolver(domainRepo),
            new ApproverEligibility(caps),
            new SeparationOfDutiesService(),
            caps,
            domainRepo,
            deputies: deputies);
        Service = new GrantListService(Tables, Visibility, Owners, inbox, Consents);
    }

    public ITableMetadataRepository Tables { get; } = Substitute.For<ITableMetadataRepository>();

    public ICatalogVisibilityService Visibility { get; } = Substitute.For<ICatalogVisibilityService>();

    public IContainerOwnership Owners { get; } = Substitute.For<IContainerOwnership>();

    public IConsentRepository Consents { get; } = Substitute.For<IConsentRepository>();

    public List<ConsentPageQuery> Queries { get; } = [];

    public bool OwnerLookupThrows { get; set; }

    public GrantListService Service { get; }

    public GrantListHarness ApproverFor(TableIdentifier table)
    {
        _approverFor.Add(table);
        return this;
    }

    public Task<GrantListScope> AuthorizeAsync(GrantListCaller caller, GrantListFilter? filter = null) =>
        Service.AuthorizeAsync(caller, filter ?? new GrantListFilter());

    public static SecurityPrincipalContext Context(
        string sid = "user:alice",
        string? role = null,
        IEnumerable<Sid>? groups = null,
        GroupResolutionStatus groupStatus = GroupResolutionStatus.Complete)
    {
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, sid), new("tenant_id", TenantA.Value) };
        if (role is not null)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        return new SecurityPrincipalContext
        {
            UserSid = new Sid(sid),
            TenantId = TenantA,
            GroupSids = groups?.ToHashSet() ?? new HashSet<Sid>(),
            GroupResolutionStatus = groupStatus,
            TenantRoles = role is null ? new HashSet<string>() : new HashSet<string>([role], StringComparer.OrdinalIgnoreCase),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
            Principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"))
        };
    }

    public static GrantListCaller Caller(
        SecurityPrincipalContext? context = null,
        bool servicePrincipal = false,
        bool appRole = false,
        bool reviewer = false,
        bool clusterAdmin = false) =>
        new(context ?? Context(), TenantA, servicePrincipal, appRole, reviewer, clusterAdmin);

    private static TableMetadata Meta(TableIdentifier id, string ownerTenant) => new()
    {
        Table = new Table { SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
        Identifier = id,
        OwnerTenantId = ownerTenant
    };
}
