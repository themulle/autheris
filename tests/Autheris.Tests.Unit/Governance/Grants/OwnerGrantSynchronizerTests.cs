using System.Security.Claims;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Products;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Grants;

[Trait("Category", "Security")]
public sealed partial class OwnerGrantSynchronizerTests
{
    private static readonly Sid GovAdminSid = new("S-1-5-21-1001-2002-3003-10");
    private static readonly Sid OwnerUserSid = new("S-1-5-21-1001-2002-3003-20");
    private static readonly Sid OtherUserSid = new("S-1-5-21-1001-2002-3003-30");
    private static readonly Sid GroupA = new("S-1-5-21-1001-2002-3003-512");
    private static readonly Sid GroupB = new("S-1-5-21-1001-2002-3003-513");
    private static readonly DateTimeOffset T0 = DateTimeOffset.UtcNow; // grants are also read with the system clock

    [Fact]
    public void GrantPolicy_OwnerKind_AllowsStandingGroupGrant_AndRejectsUserGrant()
    {
        var policy = new GrantPolicy();

        var allowed = policy.Evaluate(new GrantRequest(
            GranteeType.Group,
            GroupA.Value,
            GrantKind.Owner,
            ValidTo: null,
            Now: T0));
        allowed.Allowed.ShouldBeTrue();
        allowed.Class.ShouldBe(GrantClass.Standing);

        var denied = policy.Evaluate(new GrantRequest(
            GranteeType.User,
            OwnerUserSid.Value,
            GrantKind.Owner,
            ValidTo: T0.AddDays(30),
            Now: T0));
        denied.Allowed.ShouldBeFalse();
    }

    [Fact]
    public async Task DomainTableAssignment_CreatesOwnerGrant_AndAllowsClearReadOnClassifiedColumns()
    {
        var (domainSvc, domains, tables, consents, policy, time) = BuildDomainHarness();
        var tableId = Guid.NewGuid();
        var table = RegisterTable(tables, tableId, "crm", "public", "customers", ("id", null), ("email", "PII"), ("api_secret", "CREDENTIALS"));

        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var created = await domainSvc.CreateDomainAsync(gov, new CreateGovernanceDomainInput("CRM", OwnerGroupSid: GroupA.Value));
        created.Status.ShouldBe(DomainServiceStatus.Created);

        var assigned = await domainSvc.AssignTablesAsync(gov, created.Value!.Id, [tableId]);
        assigned.Status.ShouldBe(DomainServiceStatus.Ok);

        consents.All.Count.ShouldBe(1);
        var grant = consents.All[0];
        grant.GrantSource.ShouldBe(ConsentGrantSource.Owner);
        grant.GrantKind.ShouldBe(PermissionGrantKind.Data);
        grant.GranteeType.ShouldBe(GranteeType.Group);
        grant.GranteeSid.ShouldBe(GroupA);
        grant.ValidTo.ShouldBe(OwnerGrantSynchronizer.OwnerGrantValidTo);
        grant.IsRevoked.ShouldBeFalse();

        var protection = MakeProtection(created.Value!.Id, GroupA, ("id", null), ("email", ClassificationScopes.PiiCode), ("api_secret", ClassificationScopes.CredentialsCode));

        var ownerDecision = await policy.DecideAsync(MakeTableQuery(OwnerUserSid, [GroupA], table, protection), CancellationToken.None);
        ownerDecision.IsAllowed.ShouldBeTrue();
        ownerDecision.Grants.ShouldContain(g => g.Source == GrantSourceKind.Owner);
        ownerDecision.GetEffectiveColumnAccess("id", table).ShouldBe(ColumnAccessLevel.Clear);
        ownerDecision.GetEffectiveColumnAccess("email", table).ShouldBe(ColumnAccessLevel.Clear);
        ownerDecision.GetEffectiveColumnAccess("api_secret", table).ShouldBe(ColumnAccessLevel.Mask);

        var nonOwnerDecision = await policy.DecideAsync(MakeTableQuery(OtherUserSid, [GroupB], table, protection), CancellationToken.None);
        nonOwnerDecision.IsAllowed.ShouldBeFalse();
    }

    [Fact]
    public async Task DomainOwnerGroupChange_RevokesOldOwnerGrant_AndIssuesNewOwnerGrant()
    {
        var (domainSvc, _, tables, consents, _, _) = BuildDomainHarness();
        var tableId = Guid.NewGuid();
        RegisterTable(tables, tableId, "crm", "public", "orders", ("id", null));

        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var created = await domainSvc.CreateDomainAsync(gov, new CreateGovernanceDomainInput("Sales", OwnerGroupSid: GroupA.Value));
        await domainSvc.AssignTablesAsync(gov, created.Value!.Id, [tableId]);

        consents.Active.Count.ShouldBe(1);
        consents.Active[0].GranteeSid.ShouldBe(GroupA);

        var changed = await domainSvc.AssignOwnerGroupAsync(gov, created.Value!.Id, GroupB.Value, expectedVersion: created.Value.Version);
        changed.Status.ShouldBe(DomainServiceStatus.Ok);

        consents.All.Count.ShouldBe(2);
        consents.All.Single(c => c.GranteeSid == GroupA).IsRevoked.ShouldBeTrue();
        consents.All.Single(c => c.GranteeSid == GroupA).RevokeReason.ShouldBe(OwnerGrantSynchronizer.OwnershipChangedReason);
        consents.Active.Count.ShouldBe(1);
        consents.Active[0].GranteeSid.ShouldBe(GroupB);

        var cleared = await domainSvc.AssignOwnerGroupAsync(gov, created.Value!.Id, null, expectedVersion: changed.Value!.Version);
        cleared.Status.ShouldBe(DomainServiceStatus.Ok);

        consents.Active.ShouldBeEmpty();
        consents.All.Single(c => c.GranteeSid == GroupB).RevokeReason.ShouldBe(OwnerGrantSynchronizer.OwnershipRemovedReason);
    }

    [Fact]
    public async Task DomainTableMove_AndDelete_MovesOrRevokesOwnerGrant()
    {
        var (domainSvc, _, tables, consents, _, _) = BuildDomainHarness();
        var tableId = Guid.NewGuid();
        RegisterTable(tables, tableId, "crm", "public", "invoices", ("id", null));

        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var d1 = await domainSvc.CreateDomainAsync(gov, new CreateGovernanceDomainInput("D1", OwnerGroupSid: GroupA.Value));
        var d2 = await domainSvc.CreateDomainAsync(gov, new CreateGovernanceDomainInput("D2", OwnerGroupSid: GroupB.Value));

        await domainSvc.AssignTablesAsync(gov, d1.Value!.Id, [tableId]);
        consents.Active.Single().GranteeSid.ShouldBe(GroupA);

        await domainSvc.AssignTablesAsync(gov, d2.Value!.Id, [tableId]);
        consents.Active.Single().GranteeSid.ShouldBe(GroupB);
        consents.All.Single(c => c.GranteeSid == GroupA).IsRevoked.ShouldBeTrue();

        var deleted = await domainSvc.DeleteDomainAsync(gov, d2.Value!.Id, expectedVersion: d2.Value.Version);
        deleted.Status.ShouldBe(DomainServiceStatus.Deleted);
        consents.Active.ShouldBeEmpty();
        consents.All.Single(c => c.GranteeSid == GroupB).RevokeReason.ShouldBe(OwnerGrantSynchronizer.DomainDeletedReason);
    }

    [Fact]
    public async Task RevokedOwnerGrant_DeniesAccess_AndIsNeverRecreatedUnlessOwnershipChanges()
    {
        var (domainSvc, _, tables, consents, policy, _) = BuildDomainHarness();
        var tableId = Guid.NewGuid();
        var table = RegisterTable(tables, tableId, "crm", "public", "locations", ("id", null), ("gps", "PII"));

        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var domain = await domainSvc.CreateDomainAsync(gov, new CreateGovernanceDomainInput("Geo", OwnerGroupSid: GroupA.Value));
        await domainSvc.AssignTablesAsync(gov, domain.Value!.Id, [tableId]);

        var ownerGrant = consents.Active.Single();
        await consents.RevokeSystemConsentByIdAsync(ownerGrant.Id, GovAdminSid, "PURPOSE_LIMITATION");

        var protection = MakeProtection(domain.Value!.Id, GroupA, ("gps", ClassificationScopes.PiiCode));

        var denied = await policy.DecideAsync(MakeTableQuery(OwnerUserSid, [GroupA], table, protection), CancellationToken.None);
        denied.IsAllowed.ShouldBeFalse();

        // Re-assigning the same table to the same domain or re-saving the same owner must NOT recreate the revoked grant.
        await domainSvc.AssignTablesAsync(gov, domain.Value!.Id, [tableId]);
        await domainSvc.AssignOwnerGroupAsync(gov, domain.Value!.Id, GroupA.Value, expectedVersion: domain.Value.Version);
        consents.Active.ShouldBeEmpty();

        // Changing ownership to a different group creates a new owner grant for the new owner.
        var reloaded = await domainSvc.GetDomainAsync(gov, domain.Value!.Id);
        await domainSvc.AssignOwnerGroupAsync(gov, domain.Value!.Id, GroupB.Value, expectedVersion: reloaded.Value!.Version);
        consents.Active.Single().GranteeSid.ShouldBe(GroupB);
    }

    [Fact]
    public async Task PurposeLimitation_ExplicitDenyRestrictsColumnEvenWithActiveOwnerGrant()
    {
        var (domainSvc, _, tables, consents, policy, _) = BuildDomainHarness();
        var tableId = Guid.NewGuid();
        var table = RegisterTable(tables, tableId, "crm", "public", "profiles", ("id", null), ("email", "PII"), ("location", "PII"));

        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var domain = await domainSvc.CreateDomainAsync(gov, new CreateGovernanceDomainInput("Profiles", OwnerGroupSid: GroupA.Value));
        await domainSvc.AssignTablesAsync(gov, domain.Value!.Id, [tableId]);

        await consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableId = tableId,
            TableIdentifier = table.Identifier,
            Effect = ConsentEffect.Deny,
            GranteeType = GranteeType.Group,
            GranteeSid = GroupA,
            ValidFrom = T0.AddMinutes(-1),
            ValidTo = T0.AddDays(30),
            ColumnRules =
            [
                new ConsentColumnRule { ColumnName = "location", AccessLevel = ColumnAccessLevel.Deny }
            ]
        });

        var protection = MakeProtection(domain.Value!.Id, GroupA, ("email", ClassificationScopes.PiiCode), ("location", ClassificationScopes.PiiCode));

        var decision = await policy.DecideAsync(MakeTableQuery(OwnerUserSid, [GroupA], table, protection), CancellationToken.None);
        decision.IsAllowed.ShouldBeTrue();
        decision.GetEffectiveColumnAccess("email", table).ShouldBe(ColumnAccessLevel.Clear);
        decision.GetEffectiveColumnAccess("location", table).ShouldBe(ColumnAccessLevel.Deny);
    }

    [Fact]
    public async Task DataProduct_View_Lifecycle_SynchronizesOwnerGrant_AndAllowsClearPiiAccess()
    {
        var (productSvc, products, tables, consents, pdp) = BuildProductHarness();
        var admin = new ProductCaller(GovAdminSid, IsDataProductAdmin: true);

        var created = await productSvc.PutAsync(new ProductPutRequest(
            admin, "sales", "customer_view", DataProductKind.View,
            "SELECT id, email FROM crm.public.customers",
            OwnerGroupSid: GroupA));

        var productObj = ProductSource.ObjectOf("sales", "customer_view");
        consents.Active.Count.ShouldBe(1);
        var ownerGrant = consents.Active[0];
        ownerGrant.TableIdentifier.ShouldBe(productObj);
        ownerGrant.GrantSource.ShouldBe(ConsentGrantSource.Owner);
        ownerGrant.GranteeSid.ShouldBe(GroupA);

        var productMeta = await tables.GetTableMetadataAsync(productObj);
        productMeta.ShouldNotBeNull();

        // Product owner reads PiiMasked column clear via owner grant.
        var ownerCtx = MakeSecurityContext(OwnerUserSid, [GroupA]);
        var ownerDecision = await pdp.DecideAsync(new AccessRequest(ownerCtx, productMeta!, AccessOperation.Read, AccessTransport.Rest));
        ownerDecision.IsAllowed.ShouldBeTrue();
        ownerDecision.Grants.ShouldContain(g => g.Source == GrantSourceKind.Owner);
        ownerDecision.GetEffectiveColumnAccess("email", productMeta!).ShouldBe(ColumnAccessLevel.Clear);

        // Non-owner with a regular consent gets PiiMasked column masked.
        await consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableId = productMeta!.Table.Id,
            TableIdentifier = productObj,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = OtherUserSid,
            ValidFrom = T0.AddMinutes(-1),
            ValidTo = T0.AddDays(30),
            GrantSource = ConsentGrantSource.ConsentRequest,
            GrantKind = PermissionGrantKind.Data,
            ColumnRules =
            [
                new ConsentColumnRule { ColumnName = "order_id", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "email", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "note", AccessLevel = ColumnAccessLevel.Clear }
            ]
        });
        var nonOwnerCtx = MakeSecurityContext(OtherUserSid, []);
        var nonOwnerDecision = await pdp.DecideAsync(new AccessRequest(nonOwnerCtx, productMeta!, AccessOperation.Read, AccessTransport.Rest));
        nonOwnerDecision.IsAllowed.ShouldBeTrue();
        nonOwnerDecision.GetEffectiveColumnAccess("email", productMeta!).ShouldBe(ColumnAccessLevel.Mask);

        // Revoking the owner grant and updating the product definition must NOT recreate the owner grant.
        await consents.RevokeSystemConsentByIdAsync(ownerGrant.Id, GovAdminSid, "PURPOSE_LIMITATION");
        await productSvc.PutAsync(new ProductPutRequest(
            admin, "sales", "customer_view", DataProductKind.View,
            "SELECT id, email FROM crm.public.customers WHERE id > 0",
            OwnerGroupSid: GroupA));
        consents.Active.Where(c => c.GrantSource == ConsentGrantSource.Owner).ShouldBeEmpty();

        // Changing owner group issues a new owner grant for GroupB.
        var moved = await productSvc.SetOwnerGroupAsync(admin, "sales", "customer_view", GroupB);
        moved.OwnerGroupSid.ShouldBe(GroupB);
        consents.Active.Single(c => c.GrantSource == ConsentGrantSource.Owner).GranteeSid.ShouldBe(GroupB);

        // Retiring the product revokes the active owner grant.
        await productSvc.RetireAsync(admin, "sales", "customer_view");
        consents.Active.Where(c => c.GrantSource == ConsentGrantSource.Owner).ShouldBeEmpty();
        consents.All.Single(c => c.GrantSource == ConsentGrantSource.Owner && c.GranteeSid == GroupB).RevokeReason.ShouldBe(OwnerGrantSynchronizer.ProductRetiredReason);
    }

    [Fact]
    public async Task DataProduct_Procedure_OwnerGrant_ReturnsAllDeclaredOutputsClearIncludingNonClearedColumns()
    {
        var (productSvc, products, tables, consents, _) = BuildProductHarness();
        var admin = new ProductCaller(GovAdminSid, IsDataProductAdmin: true);

        await productSvc.PutAsync(new ProductPutRequest(
            admin, "sales", "get_orders", DataProductKind.Procedure,
            "api.api.usp_GetOrders",
            OwnerGroupSid: GroupA));

        var productObj = ProductSource.ObjectOf("sales", "get_orders");
        consents.Active.Single(c => c.GrantSource == ConsentGrantSource.Owner).TableIdentifier.ShouldBe(productObj);

        const string yaml = """
            name: get_orders
            procedure: api.usp_GetOrders
            parameters:
              - name: customer_id
                type: int
                description: Customer number
            result_table: sales.orders
            outputs:
              - order_id
              - email
              - note
            cleared_columns:
              - note
            """;

        var registry = new InMemoryProcedureRegistry();
        var definition = Autheris.Tests.Unit.Procedures.TestProcedureYaml.Definition(yaml) with { ProductSchema = "sales" };
        registry.Register(definition);
        registry.MarkActive(definition.Name, new ProcedureValidationResult(
            true, [], ["order_id", "email", "note", "undeclared_secret"], ["sales.orders"], new Dictionary<string, string>()));

        var invoker = new FakeProcedureInvoker(new RawProcedureResult(
            ["order_id", "email", "note", "undeclared_secret"],
            [new object?[] { 101, "owner@example.com", "n1", "hidden" }],
            false));
        var masking = new FakeMaskingProvider();
        var resolution = new ConsentResolutionService();
        var exec = new GovernedProcedureExecutionService(
            registry,
            invoker,
            Options.Create(new GatewayOptions()),
            new InMemoryAuditLogRepository(),
            tables,
            consents,
            resolution,
            masking,
            concurrencyGate: GrantAllReadConcurrencyGate.Instance,
            productRepository: products);

        // Product owner executes procedure: all declared outputs (including non-cleared email & order_id) are clear; undeclared is omitted.
        var ownerPrincipal = MakePrincipal(OwnerUserSid, [GroupA]);
        var ownerResult = await exec.ExecuteAsync("get_orders", new Dictionary<string, object?> { ["customer_id"] = 1 }, ownerPrincipal);
        ownerResult.Columns.ShouldBe(["order_id", "email", "note"]);
        ownerResult.Rows.Count.ShouldBe(1);
        ownerResult.Rows[0]["order_id"].ShouldBe(101);
        ownerResult.Rows[0]["email"].ShouldBe("owner@example.com");
        ownerResult.Rows[0]["note"].ShouldBe("n1");
        ownerResult.Rows[0].ContainsKey("undeclared_secret").ShouldBeFalse();

        // Non-owner with a regular grant sees only cleared_columns ("note") clear; "order_id" and "email" are masked.
        var productMeta = await tables.GetTableMetadataAsync(productObj);
        await consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableId = productMeta!.Table.Id,
            TableIdentifier = productObj,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = OtherUserSid,
            ValidFrom = T0.AddMinutes(-1),
            ValidTo = OwnerGrantSynchronizer.OwnerGrantValidTo, // the procedure service reads the system clock
            GrantSource = ConsentGrantSource.ConsentRequest,
            GrantKind = PermissionGrantKind.Data,
            ColumnRules =
            [
                new ConsentColumnRule { ColumnName = "order_id", AccessLevel = ColumnAccessLevel.Clear, Origin = ColumnRuleOrigin.Release },
                new ConsentColumnRule { ColumnName = "email", AccessLevel = ColumnAccessLevel.Clear, Origin = ColumnRuleOrigin.Release },
                new ConsentColumnRule { ColumnName = "note", AccessLevel = ColumnAccessLevel.Clear, Origin = ColumnRuleOrigin.Release }
            ]
        });
        var nonOwnerPrincipal = MakePrincipal(OtherUserSid, []);
        var nonOwnerResult = await exec.ExecuteAsync("get_orders", new Dictionary<string, object?> { ["customer_id"] = 1 }, nonOwnerPrincipal);
        nonOwnerResult.Rows[0]["order_id"].ShouldBe("***");
        nonOwnerResult.Rows[0]["email"].ShouldBe("***");
        nonOwnerResult.Rows[0]["note"].ShouldBe("n1");

        // Revoking the owner grant immediately denies the owner (procedure returns 404 / KeyNotFoundException with no existence oracle).
        var ownerGrant = consents.Active.Single(c => c.GrantSource == ConsentGrantSource.Owner);
        await consents.RevokeSystemConsentByIdAsync(ownerGrant.Id, GovAdminSid, "REVOKED_BY_GOV");
        await Should.ThrowAsync<KeyNotFoundException>(() =>
            exec.ExecuteAsync("get_orders", new Dictionary<string, object?> { ["customer_id"] = 1 }, ownerPrincipal));
    }

    private static (
        GovernanceDomainService Service,
        FakeGovernanceDomainRepository Domains,
        InMemoryTableMetadataRepository Tables,
        FakeOwnerConsentRepository Consents,
        TableAccessPolicy Policy,
        FakeTimeProvider Time) BuildDomainHarness()
    {
        var time = new FakeTimeProvider(T0);
        var tables = new InMemoryTableMetadataRepository();
        var domains = new FakeGovernanceDomainRepository(time, tables);
        var consents = new FakeOwnerConsentRepository(time);
        var audit = new InMemoryAuditWriter();
        var caps = new GovernanceCapabilities(domainRepository: domains);
        var service = new GovernanceDomainService(domains, tables, consents, audit, caps, timeProvider: time);
        var policy = new TableAccessPolicy(
            consents,
            new ConsentResolutionService(),
            new InMemoryConsentCacheService(),
            new GatewayOptions(),
            NullMandatoryRowFilterResolver.Instance,
            timeProvider: time);
        return (service, domains, tables, consents, policy, time);
    }

    private static (
        DataProductService Service,
        InMemoryDataProductRepository Products,
        InMemoryTableMetadataRepository Tables,
        FakeOwnerConsentRepository Consents,
        AccessDecisionPoint Pdp) BuildProductHarness(
        IGovernanceWriteInvalidator? writeInvalidator = null,
        IAuditWriter? auditWriter = null,
        ILogger<DataProductService>? logger = null)
    {
        var time = new FakeTimeProvider(T0);
        var products = new InMemoryDataProductRepository();
        var tables = new InMemoryTableMetadataRepository();
        var consents = new FakeOwnerConsentRepository(time);
        var audit = auditWriter ?? new InMemoryAuditWriter();
        var ownership = new InMemoryContainerOwnership();
        var authority = new ProductAuthorityService(ownership, products, time);
        RegisterTable(tables, Guid.NewGuid(), "crm", "public", "customers", ("id", null), ("email", "PII"));
        var catalogColumns = new ProductCatalogColumns(tables);
        var catalogStore = new FakeProductCatalogStore(tables);
        var service = new DataProductService(
            products,
            authority,
            catalogColumns,
            new FastSqlEngine(),
            ownership,
            audit,
            NSubstitute.Substitute.For<Autheris.Application.ConsentRequests.Events.IConsentEventOutbox>(),
            timeProvider: time,
            catalogStore: catalogStore,
            ownerGrants: new OwnerGrantSynchronizer(consents, tables, timeProvider: time),
            writeInvalidator: writeInvalidator,
            logger: logger);
        var pdp = new AccessDecisionPoint(
            Options.Create(new GatewayOptions()),
            resolutionService: new ConsentResolutionService(),
            consentRepository: consents,
            cacheService: new InMemoryConsentCacheService(),
            mandatoryFilters: NullMandatoryRowFilterResolver.Instance,
            timeProvider: time,
            productRepository: products);
        return (service, products, tables, consents, pdp);
    }

    private static EffectiveProtection MakeProtection(Guid domainId, Sid? ownerGroup, params (string Name, string? MaskCategory)[] cols) =>
        new(
            new ContainerRef(ContainerKind.Domain, domainId),
            ownerGroup,
            ProtectionClass.Confidential,
            ProtectionClass.Confidential,
            TableMaskCategory: null,
            cols.ToDictionary(c => c.Name, c => new ColumnProtection(ProtectionClass.Confidential, c.MaskCategory), StringComparer.OrdinalIgnoreCase),
            CatalogVisibilityMode.OnRequest);

    private static TableMetadata RegisterTable(
        InMemoryTableMetadataRepository tables,
        Guid tableId,
        string source,
        string schema,
        string name,
        params (string Name, string? Classification)[] cols)
    {
        var id = new TableIdentifier(source, schema, name);
        var columns = cols.Select(c => new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = c.Name, DataType = "nvarchar" }).ToList();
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

        var meta = new TableMetadata
        {
            Identifier = id,
            Table = new Table { Id = tableId, SourceName = source, SchemaName = schema, TableName = name, IsActive = true },
            Columns = columns,
            ColumnClassifications = classifications
        };
        tables.UpsertTableMetadataAsync(meta).GetAwaiter().GetResult();
        return meta;
    }

    private static SecurityPrincipalContext MakeCaller(Sid sid, string role, IReadOnlySet<Sid>? groups = null)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid.Value),
            new(ClaimTypes.Role, role)
        };
        var principal = PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer")));
        return SecurityPrincipalContext.FromPrincipal(principal) with
        {
            GroupSids = groups ?? new HashSet<Sid>(),
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
    }

    private static ClaimsPrincipal MakePrincipal(Sid sid, IEnumerable<Sid> groups)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid.Value)
        };
        foreach (var g in groups)
        {
            claims.Add(IdentityClaimIssuers.CreateGroupSidClaim(g.Value));
        }

        return PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer")));
    }

    private static SecurityPrincipalContext MakeSecurityContext(Sid sid, IEnumerable<Sid> groups)
    {
        var principal = MakePrincipal(sid, groups);
        return SecurityPrincipalContext.FromPrincipal(principal) with
        {
            GroupSids = groups.ToHashSet(),
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
    }

    private static TableAccessQuery MakeTableQuery(Sid userSid, IEnumerable<Sid> groups, TableMetadata meta, EffectiveProtection protection)
    {
        var principal = MakePrincipal(userSid, groups);
        return new TableAccessQuery(
            userSid,
            groups.ToHashSet(),
            new HashSet<string>(),
            meta,
            principal.Claims,
            Principal: principal,
            Protection: protection);
    }

    private sealed class FakeGovernanceDomainRepository(TimeProvider time, InMemoryTableMetadataRepository tables) : IGovernanceDomainRepository
    {
        private readonly Dictionary<Guid, GovernanceDomain> _domains = [];
        private readonly Dictionary<Guid, Guid> _tableToDomain = [];

        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>(_domains.Values.Skip(offset).Take(limit).ToList());

        public Task<GovernanceDomain?> GetAsync(Guid domainId, CancellationToken ct = default) =>
            Task.FromResult(_domains.TryGetValue(domainId, out var d) ? d : null);

        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default)
        {
            var stored = domain with { Version = expectedVersion + 1, UpdatedAt = time.GetUtcNow() };
            _domains[domain.Id] = stored;
            AfterUpsert?.Invoke(stored);
            return Task.FromResult(new GovernanceDomainUpsertResult(
                expectedVersion == 0 ? GovernanceDomainWriteStatus.Created : GovernanceDomainWriteStatus.Updated,
                stored));
        }

        /// <summary>Runs right before a delete is applied: a concurrent change in the same window.</summary>
        public Action? BeforeDelete { get; set; }

        public Task<bool> DeleteAsync(Guid domainId, int expectedVersion, CancellationToken ct = default)
        {
            BeforeDelete?.Invoke();
            if (!_domains.TryGetValue(domainId, out var d) || d.Version != expectedVersion)
            {
                return Task.FromResult(false);
            }

            _domains.Remove(domainId);
            foreach (var key in _tableToDomain.Where(kv => kv.Value == domainId).Select(kv => kv.Key).ToList())
            {
                _tableToDomain.Remove(key);
            }

            return Task.FromResult(true);
        }

        public Task<GovernanceDomain> EnsureUnassignedAsync(CancellationToken ct = default)
        {
            if (!_domains.TryGetValue(Guid.Empty, out var unassigned))
            {
                unassigned = new GovernanceDomain(Guid.Empty, "Unassigned", null, null, null, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, true, 1, time.GetUtcNow(), time.GetUtcNow());
                _domains[Guid.Empty] = unassigned;
            }

            return Task.FromResult(unassigned);
        }

        /// <summary>Runs right after the assignment is stored, before the caller continues: a concurrent request in the same window.</summary>
        public Action? AfterAssignTables { get; set; }

        /// <summary>Runs right after a domain row is stored.</summary>
        public Action<GovernanceDomain>? AfterUpsert { get; set; }

        public List<int> PageLimits { get; } = [];

        public Task AssignTablesAsync(Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default)
        {
            foreach (var id in tableIds)
            {
                _tableToDomain[id] = domainId;
            }

            AfterAssignTables?.Invoke();
            return Task.CompletedTask;
        }

        public async Task<IReadOnlyList<DomainTableRef>> ListDomainTablesPageAsync(Guid domainId, Guid? afterTableId, int limit, CancellationToken ct = default)
        {
            PageLimits.Add(limit);
            var ids = _tableToDomain.Where(kv => kv.Value == domainId).Select(kv => kv.Key)
                .Where(id => afterTableId is not { } after || id.CompareTo(after) > 0)
                .OrderBy(id => id).Take(limit).ToList();
            var all = await Autheris.Application.Catalog.CatalogTablePageReader.ReadAllAsync(
                tables, new Autheris.Application.Catalog.CatalogTableQuery(IncludeInactive: true), ct: ct).ConfigureAwait(false);
            var byId = all.ToDictionary(t => t.Table.Id, t => t.Identifier);
            return ids.Where(byId.ContainsKey).Select(id => new DomainTableRef(id, byId[id])).ToList();
        }

        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(Guid tableId, CancellationToken ct = default) =>
            Task.FromResult<(ObjectProtection?, IReadOnlyDictionary<string, ObjectProtection>)>((null, new Dictionary<string, ObjectProtection>()));

        public Task SetProtectionAsync(Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) => Task.CompletedTask;
        public Task SetTableProtectionAsync(Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) => Task.CompletedTask;

        public Task<ContainerDefaults> GetContainerForTableAsync(Guid tableId, CancellationToken ct = default)
        {
            if (_tableToDomain.TryGetValue(tableId, out var domainId) && _domains.TryGetValue(domainId, out var domain))
            {
                return Task.FromResult(new ContainerDefaults(new ContainerRef(ContainerKind.Domain, domain.Id), domain.OwnerGroupSid, domain.DefaultClass, domain.Visibility));
            }

            return Task.FromResult(ContainerDefaults.Unassigned);
        }

        public async Task<IReadOnlyList<TableIdentifier>> ListDomainTablesAsync(Guid domainId, int limit, CancellationToken ct = default)
        {
            var ids = _tableToDomain.Where(kv => kv.Value == domainId).Select(kv => kv.Key).Take(limit).ToHashSet();
            var allTables = await Autheris.Application.Catalog.CatalogTablePageReader.ReadAllAsync(
                tables, new Autheris.Application.Catalog.CatalogTableQuery(IncludeInactive: true), ct: ct).ConfigureAwait(false);
            return allTables.Where(t => ids.Contains(t.Table.Id)).Select(t => t.Identifier).ToList();
        }
    }

    private sealed class FakeProductCatalogStore(InMemoryTableMetadataRepository tables) : IProductCatalogStore
    {
        public async Task PersistAsync(DataProduct product, DateTimeOffset? loadedAt, CancellationToken ct = default)
        {
            var projected = ProductCatalogProjector.Project(product, loadedAt, DateTimeOffset.UtcNow);
            await tables.UpsertTableMetadataAsync(projected, ct).ConfigureAwait(false);
        }
    }

    private sealed class FakeProcedureInvoker(RawProcedureResult result) : IProcedureInvoker
    {
        public Task<RawProcedureResult> ExecuteReadAsync(
            ProcedureDefinition definition, IReadOnlyDictionary<string, object?> parameters, ProcedureSecurityContext context, int maxRows, CancellationToken ct = default) =>
            Task.FromResult(result);

        public Task<ProcedureWriteOutcome> ExecuteWriteAsync(
            ProcedureDefinition definition, IReadOnlyDictionary<string, object?> parameters, ProcedureSecurityContext context, long? maxAffectedRows, CancellationToken ct = default) =>
            Task.FromResult(new ProcedureWriteOutcome(0));
    }

    private sealed class FakeMaskingProvider : IColumnMaskingProvider
    {
        public object? MaskValue(string columnName, object? value, MaskingRule rule) => "***";
    }
}
