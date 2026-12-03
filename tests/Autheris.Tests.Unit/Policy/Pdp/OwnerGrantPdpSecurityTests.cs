using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Policy.Services;
using Autheris.Application.Products;
using Autheris.Application.Services;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance;
using Autheris.Tests.Unit.Products;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Policy.Pdp;

[Trait("Category", "Security")]
public sealed class OwnerGrantPdpSecurityTests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly Sid OwnerUserSid = new("S-1-5-21-1001-2002-3003-20");
    private static readonly Sid OwnerGroupSid = new("S-1-5-21-1001-2002-3003-512");
    private static readonly DateTimeOffset T0 = new(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task OwnerGrant_OnProductWithPiiMaskedColumn_MasksPiiMasked_AndAllowsClearEligibleAndNonPii()
    {
        var time = new FakeTimeProvider(T0);
        var products = new InMemoryDataProductRepository();
        var consents = new OwnerAndUnmaskConsentRepository();
        var productObj = ProductSource.ObjectOf(Tenant, "sales", "customers_view");
        var baseTable = new TableIdentifier("crm", "public", "customers");

        var productId = Guid.NewGuid();
        var product = new DataProduct(
            Id: productId,
            Tenant: Tenant,
            Schema: "sales",
            Name: "customers_view",
            Kind: DataProductKind.View,
            Definition: "SELECT id, email, display_name FROM crm.public.customers",
            DefinitionHash: "hash-customers-view",
            BaseObjects: [baseTable],
            Columns:
            [
                new DataProductColumn("id", "int", ProductColumnClass.NonPii, [new ColumnLineage(baseTable, "id")], null, null),
                new DataProductColumn("email", "varchar", ProductColumnClass.PiiMasked, [new ColumnLineage(baseTable, "email")], null, null),
                new DataProductColumn("display_name", "varchar", ProductColumnClass.PiiClearEligible, [new ColumnLineage(baseTable, "display_name")], "Owner", "public display")
            ],
            CreatedBy: OwnerUserSid,
            Authority: ProductCreatorAuthority.DataProductAdmin,
            Status: DataProductStatus.Active,
            ManagedBy: null,
            Load: LoadSettings.Default,
            Limits: ProductLimits.Default,
            Description: null,
            OwnerGroupSid: OwnerGroupSid);
        await products.CreateProductAsync(
            product,
            new DataProductVersion(productId, 1, product.DefinitionHash, product.Definition, OwnerUserSid, ProductCreatorAuthority.DataProductAdmin, T0));

        var productMeta = ProductCatalogProjector.Project(product, T0, T0);
        consents.Add(OwnerGrant(productMeta.Table.Id, productObj));
        // Even an explicit Unmask grant does not lift PiiMasked on a view product without Data Governance reclassification.
        consents.Add(UnmaskGrant(productObj));

        using var epochs = new GovernanceEpochProvider(new ZeroEpochStore(), timeProvider: time);
        using var unmaskResolver = new UnmaskGrantResolver(consents, epochs, timeProvider: time);
        var pdp = CreatePdp(
            consents,
            time,
            products: products,
            protection: MakeProtection(ProtectionClass.Confidential, null),
            unmaskResolver: unmaskResolver,
            withClassificationResolver: true);

        var decision = await pdp.DecideAsync(new AccessRequest(MakeSubject(), productMeta, AccessOperation.Read, AccessTransport.Rest));

        decision.IsAllowed.ShouldBeTrue();
        decision.Grants.ShouldContain(g => g.Source == GrantSourceKind.Owner);
        decision.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Mask);
        decision.GetEffectiveColumnAccess("email", productMeta).ShouldBe(ColumnAccessLevel.Mask);
        decision.GetEffectiveColumnAccess("id", productMeta).ShouldBe(ColumnAccessLevel.Clear);
        decision.GetEffectiveColumnAccess("display_name", productMeta).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task OwnerGrant_OnSecretClassTable_WithoutUnmaskGrant_MasksClassifiedColumns(
        bool withClassificationResolver,
        bool withMaskCategoryInProtection)
    {
        var time = new FakeTimeProvider(T0);
        var consents = new OwnerAndUnmaskConsentRepository();
        var tableId = Guid.NewGuid();
        var tableMeta = MakeTableMetadata(
            tableId,
            ("id", null),
            ("email", ClassificationScopes.PiiCode),
            ("api_secret", ClassificationScopes.CredentialsCode));

        consents.Add(OwnerGrant(tableId, tableMeta.Identifier));

        var protection = MakeProtection(
            ProtectionClass.Confidential,
            tableMaskCategory: null,
            ("email", ProtectionClass.Secret, withMaskCategoryInProtection ? ClassificationScopes.PiiCode : null),
            ("api_secret", ProtectionClass.Secret, withMaskCategoryInProtection ? ClassificationScopes.CredentialsCode : null));

        using var epochs = new GovernanceEpochProvider(new ZeroEpochStore(), timeProvider: time);
        using var unmaskResolver = new UnmaskGrantResolver(consents, epochs, timeProvider: time);
        var pdp = CreatePdp(
            consents,
            time,
            protection: protection,
            unmaskResolver: unmaskResolver,
            withClassificationResolver: withClassificationResolver);

        var decision = await pdp.DecideAsync(new AccessRequest(MakeSubject(), tableMeta, AccessOperation.Read, AccessTransport.Rest));

        decision.IsAllowed.ShouldBeTrue();
        decision.Grants.ShouldContain(g => g.Source == GrantSourceKind.Owner);
        decision.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Mask);
        decision.GetEffectiveColumnAccess("email", tableMeta).ShouldBe(ColumnAccessLevel.Mask);
        decision.GetEffectiveColumnAccess("api_secret", tableMeta).ShouldBe(ColumnAccessLevel.Mask);
        decision.GetEffectiveColumnAccess("id", tableMeta).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OwnerGrant_OnSecretClassTable_WithValidUnmaskGrant_ClearsUnmaskedColumns_ButKeepsCredentialsMasked(
        bool withClassificationResolver)
    {
        var time = new FakeTimeProvider(T0);
        var consents = new OwnerAndUnmaskConsentRepository();
        var tableId = Guid.NewGuid();
        var tableMeta = MakeTableMetadata(
            tableId,
            ("id", null),
            ("email", ClassificationScopes.PiiCode),
            ("ssn", ClassificationScopes.PiiSpecialCode),
            ("api_secret", ClassificationScopes.CredentialsCode));

        consents.Add(OwnerGrant(tableId, tableMeta.Identifier));
        consents.Add(UnmaskGrant(tableMeta.Identifier, targetColumns: ["email"]));

        var protection = MakeProtection(
            ProtectionClass.Secret,
            tableMaskCategory: null,
            ("email", ProtectionClass.Secret, ClassificationScopes.PiiCode),
            ("ssn", ProtectionClass.Secret, ClassificationScopes.PiiSpecialCode),
            ("api_secret", ProtectionClass.Secret, ClassificationScopes.CredentialsCode));

        using var epochs = new GovernanceEpochProvider(new ZeroEpochStore(), timeProvider: time);
        using var unmaskResolver = new UnmaskGrantResolver(consents, epochs, timeProvider: time);
        var pdp = CreatePdp(
            consents,
            time,
            protection: protection,
            unmaskResolver: unmaskResolver,
            withClassificationResolver: withClassificationResolver);

        var decision = await pdp.DecideAsync(new AccessRequest(MakeSubject(), tableMeta, AccessOperation.Read, AccessTransport.Rest));

        decision.IsAllowed.ShouldBeTrue();
        decision.Grants.ShouldContain(g => g.Source == GrantSourceKind.Owner);
        decision.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Clear);
        decision.GetEffectiveColumnAccess("email", tableMeta).ShouldBe(ColumnAccessLevel.Clear);
        decision.GetEffectiveColumnAccess("ssn", tableMeta).ShouldBe(ColumnAccessLevel.Mask);
        decision.GetEffectiveColumnAccess("api_secret", tableMeta).ShouldBe(ColumnAccessLevel.Mask);
        decision.GetEffectiveColumnAccess("id", tableMeta).ShouldBe(ColumnAccessLevel.Clear);
    }

    private static AccessDecisionPoint CreatePdp(
        IConsentRepository consents,
        TimeProvider time,
        IDataProductRepository? products = null,
        EffectiveProtection? protection = null,
        IUnmaskGrantResolver? unmaskResolver = null,
        bool withClassificationResolver = true)
    {
        var gatewayOptions = Options.Create(new GatewayOptions());
        var maskingProvider = new SqlDataMaskingProvider(gatewayOptions);
        var typedSources = new TypedPolicySources(
            new RowPolicyFactory(new PolicyPredicateRenderer()),
            new ColumnMaskPolicyFactory(maskingProvider),
            ClassificationResolver: withClassificationResolver ? new ClassificationAccessResolver(maskingProvider, timeProvider: time) : null);
        var accessSettings = new StubSettingsProvider(TenantAccessPolicy.FromDeploymentDefaults(Tenant, new AccessPolicyOptions()));

        return new AccessDecisionPoint(
            gatewayOptions,
            resolutionService: new ConsentResolutionService(),
            consentRepository: consents,
            cacheService: NullConsentCacheService.Instance,
            mandatoryFilters: NullMandatoryRowFilterResolver.Instance,
            typedPolicies: typedSources,
            timeProvider: time,
            productRepository: products,
            protectionProvider: protection is null ? null : new StubProtectionProvider(protection),
            accessPolicySettings: accessSettings,
            unmaskResolver: unmaskResolver);
    }

    private static SecurityPrincipalContext MakeSubject()
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, OwnerUserSid.Value),
            new("tenant_id", Tenant.Value),
            IdentityClaimIssuers.CreateGroupSidClaim(OwnerGroupSid.Value)
        };
        var principal = PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer")));
        return SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: Tenant) with
        {
            GroupSids = new HashSet<Sid> { OwnerGroupSid },
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
    }

    private static Consent OwnerGrant(Guid tableId, TableIdentifier tableIdentifier) => new()
    {
        Id = Guid.NewGuid(),
        TableId = tableId,
        TableIdentifier = tableIdentifier,
        TenantId = Tenant,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.Group,
        GranteeSid = OwnerGroupSid,
        CreatedBySid = OwnerUserSid,
        ValidFrom = T0.AddMinutes(-1),
        ValidTo = new DateTimeOffset(9999, 12, 31, 23, 59, 59, TimeSpan.Zero),
        GrantSource = ConsentGrantSource.Owner,
        GrantKind = PermissionGrantKind.Data,
        ColumnSetMode = ColumnSetMode.Explicit,
        ColumnRules = []
    };

    private static Consent UnmaskGrant(TableIdentifier tableIdentifier, IReadOnlyList<string>? targetColumns = null) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = tableIdentifier,
        TenantId = Tenant,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.Group,
        GranteeSid = OwnerGroupSid,
        CreatedBySid = OwnerUserSid,
        ValidFrom = T0.AddMinutes(-1),
        ValidTo = T0.AddDays(30),
        GrantSource = ConsentGrantSource.ConsentRequest,
        GrantKind = PermissionGrantKind.Unmask,
        TargetColumns = targetColumns
    };

    private static TableMetadata MakeTableMetadata(Guid tableId, params (string Name, string? Classification)[] cols)
    {
        var id = new TableIdentifier("hr", "public", "employees");
        var columns = cols.Select(c => new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = c.Name, DataType = "varchar" }).ToList();
        var colIdByName = columns.ToDictionary(c => c.ColumnName, c => c.Id, StringComparer.OrdinalIgnoreCase);
        var classifications = cols
            .Where(c => !string.IsNullOrWhiteSpace(c.Classification))
            .ToDictionary(
                c => c.Name,
                c => (IReadOnlyList<ColumnClassification>)
                [
                    new ColumnClassification { TableColumnId = colIdByName[c.Name].ToString("D"), Code = c.Classification!, Source = "MANUAL" }
                ],
                StringComparer.OrdinalIgnoreCase);

        return new TableMetadata
        {
            Identifier = id,
            OwnerTenantId = Tenant.Value,
            Table = new Table { Id = tableId, SourceName = "hr", SchemaName = "public", TableName = "employees", IsActive = true },
            Columns = columns,
            ColumnClassifications = classifications
        };
    }

    private static EffectiveProtection MakeProtection(
        ProtectionClass tableClass,
        string? tableMaskCategory,
        params (string Name, ProtectionClass Class, string? MaskCategory)[] columns) =>
        new(
            Container: new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
            OwnerGroupSid: OwnerGroupSid,
            TableClass: tableClass,
            DeclaredTableClass: tableClass,
            TableMaskCategory: tableMaskCategory,
            Columns: columns.ToDictionary(c => c.Name, c => new ColumnProtection(c.Class, c.MaskCategory), StringComparer.OrdinalIgnoreCase),
            Visibility: CatalogVisibilityMode.OnRequest);

    private sealed class OwnerAndUnmaskConsentRepository : IConsentRepository
    {
        private readonly List<Consent> _consents = [];

        public void Add(Consent consent) => _consents.Add(consent);

        public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(
            IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, TenantId? tenantId, CancellationToken ct = default)
        {
            var set = subjects.ToHashSet();
            IReadOnlyList<Consent> result = _consents
                .Where(c => c.TenantId == tenantId
                            && c.GrantKind == PermissionGrantKind.Data
                            && c.TableIdentifier == table
                            && c.GranteeSid is { } g && set.Contains(g)
                            && (c.IsActive(atTime) || (c.Effect == ConsentEffect.Deny && c.ValidFrom > atTime)))
                .ToList();
            return Task.FromResult(result);
        }

        public Task<IReadOnlyList<Consent>> GetActiveUnmaskGrantsForSubjectsAsync(
            IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, TenantId tenantId, CancellationToken ct = default)
        {
            var set = subjects.ToHashSet();
            IReadOnlyList<Consent> result = _consents
                .Where(c => c.TenantId == tenantId
                            && c.GrantKind == PermissionGrantKind.Unmask
                            && c.TableIdentifier == table
                            && c.GranteeSid is { } g && set.Contains(g)
                            && c.IsActive(atTime))
                .ToList();
            return Task.FromResult(result);
        }

        public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(
            IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, TenantId? tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);

        public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) =>
            Task.FromResult(_consents.FirstOrDefault(c => c.Id == consentId));

        public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);

        public Task<IReadOnlyList<Consent>> GetActiveConsentsByConsentRequestIdAsync(Guid consentRequestId, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);

        public Task<Consent> CreateConsentAsync(Consent consent, CancellationToken ct = default)
        {
            _consents.Add(consent);
            return Task.FromResult(consent);
        }

        public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task<bool> RevokeSystemConsentAsync(Guid consentId, Guid consentRequestId, Sid revokedBySid, string reason, CancellationToken ct = default) =>
            Task.FromResult(false);

        public Task<Autheris.Application.Governance.Paging.ConsentPage> GetConsentPageAsync(
            Autheris.Application.Governance.Paging.ConsentPageQuery query, CancellationToken ct = default) =>
            Task.FromResult(new Autheris.Application.Governance.Paging.ConsentPage([], null));

        public Task ReplaceConsentsAsync(
            IReadOnlyList<Guid> revokeConsentIds,
            IReadOnlyList<Consent> create,
            Sid actor,
            string reason,
            ConsentRevocationAuthority authority,
            IReadOnlyList<AuditLogEntry>? auditEntries = null,
            CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class StubProtectionProvider(EffectiveProtection protection) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(protection);
    }

    private sealed class StubSettingsProvider(TenantAccessPolicy policy) : IAccessPolicySettingsProvider
    {
        public Task<TenantAccessPolicy> GetEffectiveAsync(TenantId tenant, CancellationToken ct = default) =>
            Task.FromResult(policy);

        public Task<AccessPolicyUpdateResult> UpdateAsync(TenantId tenant, TenantAccessPolicyUpdate update, int expectedVersion, Sid actor, CancellationToken ct = default) =>
            throw new NotImplementedException();
    }

    private sealed class ZeroEpochStore : IGovernanceEpochStore
    {
        public Task<long> GetEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(0L);
        public Task<long> BumpEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(1L);
    }
}
