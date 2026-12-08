namespace Autheris.Tests.Unit.Governance.Classification;

using System.Security.Claims;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;

/// <summary>Records every write and answers with a configurable result (default: applied, every added code stored with the writer's source).</summary>
internal sealed class RecordingColumnStore : IColumnClassificationStore
{
    public List<ColumnClassificationWrite> Writes { get; } = [];

    public Func<ColumnClassificationWrite, ColumnClassificationWriteResult> Respond { get; set; } = DefaultApplied;

    public Task<ColumnClassificationWriteResult> ApplyAsync(ColumnClassificationWrite write, CancellationToken ct = default)
    {
        Writes.Add(write);
        return Task.FromResult(Respond(write));
    }

    public List<TableProtectionWrite> TableWrites { get; } = [];

    public Func<TableProtectionWrite, TableProtectionWriteResult> RespondTable { get; set; } =
        static _ => new TableProtectionWriteResult(ColumnWriteOutcome.Applied, null, null, [], []);

    public Task<TableProtectionWriteResult> ApplyTableProtectionAsync(TableProtectionWrite write, CancellationToken ct = default)
    {
        TableWrites.Add(write);
        return Task.FromResult(RespondTable(write));
    }

    public static ColumnClassificationWriteResult DefaultApplied(ColumnClassificationWrite write) =>
        new(
            ColumnWriteOutcome.Applied,
            ColumnClassificationState.Empty,
            new ColumnClassificationState(
                [.. write.AddCodes.Concat(write.SetCodes ?? []).Select(c => (write.Scope, c, write.Source))],
                write.Protection is { Class: not null } or { MaskCategory: not null } ? new ObjectProtection(write.Protection!.Class, write.Protection.MaskCategory, write.Source) : null));
}

/// <summary>Records every cache flush the service requests.</summary>
internal sealed class RecordingWriteInvalidator : Autheris.Application.Governance.Caching.IGovernanceWriteInvalidator
{
    public List<string> Calls { get; } = [];

    public Task InvalidateTablesAsync(
        TenantId? tenant, IEnumerable<TableIdentifier> tables, Autheris.Application.Catalog.CatalogVersion? catalogVersion = null,
        Action<string>? metadataInvalidator = null, CancellationToken ct = default)
    {
        Calls.Add(nameof(InvalidateTablesAsync));
        return Task.CompletedTask;
    }

    public Task InvalidateWideAsync(
        TenantId? tenant, Autheris.Application.Catalog.CatalogVersion? catalogVersion = null, long governanceEpoch = 0, Guid? tableId = null,
        DateTimeOffset? occurredAtUtc = null, bool invalidateAccessProfiles = false, CancellationToken ct = default)
    {
        Calls.Add(nameof(InvalidateWideAsync));
        return Task.CompletedTask;
    }

    public Task PublishCatalogChangedAsync(Autheris.Application.Catalog.CatalogVersion version, CancellationToken ct = default)
    {
        Calls.Add(nameof(PublishCatalogChangedAsync));
        return Task.CompletedTask;
    }
}

/// <summary>A tenant-a table with one column, an owner group, and a real service over fakes.</summary>
internal sealed class ColumnClassificationFixture
{
    public static readonly TenantId TenantA = new("tenant-a");
    public static readonly TenantId TenantB = new("tenant-b");
    public static readonly Guid ColumnId = Guid.Parse("3f6c4b0e-5a37-4d6b-9d1e-0a1b2c3d4e5f");
    public static readonly Guid UnknownColumnId = Guid.Parse("11111111-2222-3333-4444-555555555555");
    public static readonly Sid OwnerGroupSid = new("S-1-5-21-1001-512");
    public static readonly TableIdentifier Orders = new("crm", "public", "orders");

    /// <summary>The dotted address of the seeded column (what the routes take).</summary>
    public static readonly string ColumnDottedId = "crm.public.orders.email";
    public static readonly DateTimeOffset T0 = new(2026, 12, 7, 10, 0, 0, TimeSpan.Zero);

    private int _commits;

    private ColumnClassificationFixture(string? tableOwnerTenant, IAuditWriter audit, ProtectionClass tableClass, ProtectionClass? columnOverride)
    {
        var domainId = Guid.NewGuid();
        var tableId = Guid.NewGuid();
        TableId = tableId;
        Audit = audit;
        Domains = Substitute.For<IGovernanceDomainRepository, IAtomicGovernanceDomainRepository>();
        ((IAtomicGovernanceDomainRepository)Domains)
            .ExecuteInTransactionAsync(Arg.Any<Func<CancellationToken, Task>>(), Arg.Any<CancellationToken>())
            .Returns(call => RunAtomicAsync(call.Arg<Func<CancellationToken, Task>>(), call.Arg<CancellationToken>()));
        Domains.GetAsync(TenantA, domainId, Arg.Any<CancellationToken>())
            .Returns(new GovernanceDomain(domainId, TenantA, "CRM", null, null, OwnerGroupSid, tableClass, CatalogVisibilityMode.OnRequest, false, 1, T0, T0));
        Domains.GetContainerForTableAsync(Arg.Any<TenantId>(), tableId, Arg.Any<CancellationToken>())
            .Returns(new ContainerDefaults(new ContainerRef(ContainerKind.Domain, domainId), OwnerGroupSid, tableClass, CatalogVisibilityMode.OnRequest, IsValid: true));
        Domains.GetProtectionAsync(Arg.Any<TenantId>(), tableId, Arg.Any<CancellationToken>())
            .Returns((
                (ObjectProtection?)new ObjectProtection(tableClass),
                (IReadOnlyDictionary<string, ObjectProtection>)(columnOverride is { } c
                    ? new Dictionary<string, ObjectProtection> { ["email"] = new(c, null, "ADMIN") }
                    : new Dictionary<string, ObjectProtection>())));

        Tables = new InMemoryTableMetadataRepository(new TableMetadata
        {
            Identifier = Orders,
            OwnerTenantId = tableOwnerTenant,
            Table = new Table { Id = tableId, SourceName = "crm", SchemaName = "public", TableName = "orders", IsActive = true },
            Columns = [new TableColumn { Id = ColumnId, TableId = tableId, ColumnName = "email" }]
        });
        Classifications = new TestInMemoryClassificationStore(TenantA.Value);
        Classifications.ColumnTables[ColumnId.ToString()] = Orders;
        // A column whose table has no metadata (the same 404 as an unknown column).
        Classifications.ColumnTables[UnknownColumnId.ToString()] = new TableIdentifier("crm", "public", "missing");

        Store = new RecordingColumnStore();
        var time = new FakeTimeProvider(T0);
        var capabilities = new GovernanceCapabilities(domainRepository: Domains);
        Time = time;
        Capabilities = capabilities;
        Invalidator = new RecordingWriteInvalidator();
        Domain = new GovernanceDomainService(
            Domains, Tables, Substitute.For<IConsentRepository>(), audit, capabilities, timeProvider: time, writeInvalidator: Invalidator, columnStore: Store);
        Service = new ColumnClassificationService(Domain, Tables, Classifications, Store, capabilities, time);
    }

    public IAuditWriter Audit { get; }

    public Guid TableId { get; }

    public GovernanceDomainService Domain { get; }

    /// <summary>The cache invalidator the service flushes through (a recording substitute).</summary>
    public RecordingWriteInvalidator Invalidator { get; }

    public IGovernanceCapabilities Capabilities { get; }

    public TimeProvider Time { get; }

    public IGovernanceDomainRepository Domains { get; }

    public InMemoryTableMetadataRepository Tables { get; }

    public TestInMemoryClassificationStore Classifications { get; }

    public RecordingColumnStore Store { get; }

    public ColumnClassificationService Service { get; }

    /// <summary>Number of atomic units that completed without an exception.</summary>
    public int Commits => _commits;

    public InMemoryAuditWriter Audits => (InMemoryAuditWriter)Audit;

    public static ColumnClassificationFixture Create(
        string? tableOwnerTenant = "tenant-a",
        IAuditWriter? audit = null,
        ProtectionClass tableClass = ProtectionClass.Confidential,
        ProtectionClass? columnOverride = null) =>
        new(tableOwnerTenant, audit ?? new InMemoryAuditWriter(), tableClass, columnOverride);

    public static SecurityPrincipalContext Principal(string sid, string tenant, string role, bool inOwnerGroup = false, bool degraded = false)
    {
        var claims = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new(ClaimTypes.PrimarySid, sid),
            new("tenant_id", tenant),
            new(ClaimTypes.Role, role)
        ], "Bearer"));
        return SecurityPrincipalContext.FromPrincipal(claims, overrideTenant: new TenantId(tenant)) with
        {
            GroupSids = inOwnerGroup ? new HashSet<Sid> { OwnerGroupSid } : new HashSet<Sid>(),
            GroupResolutionStatus = degraded ? GroupResolutionStatus.Degraded : GroupResolutionStatus.Complete
        };
    }

    public static SecurityPrincipalContext GovernanceAdmin(string tenant = "tenant-a") => Principal("S-1-GOV", tenant, "GovernanceAdmin");

    public static SecurityPrincipalContext Owner() => Principal("S-1-OWNER", "tenant-a", "Consumer", inOwnerGroup: true);

    public static SecurityPrincipalContext Stranger() => Principal("S-1-STRANGER", "tenant-a", "Consumer");

    public static SecurityPrincipalContext ClusterAdmin() =>
        GovernanceAdmin() with { ClusterRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "ClusterAdmin" } };

    public static HttpContext Http(SecurityPrincipalContext principal, string? query = null, string? body = null)
    {
        var context = new DefaultHttpContext { User = principal.Principal! };
        context.Items[SecurityPrincipalContext.ItemKey] = principal;
        if (principal.ResolvedTenant is { } tenant)
        {
            context.Items[SecurityPrincipalContext.TenantIdItemKey] = tenant;
        }

        if (query is not null)
        {
            context.Request.QueryString = new QueryString(query);
        }

        if (body is not null)
        {
            context.Request.ContentType = "application/json";
            context.Request.Body = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(body));
        }

        return context;
    }

    public static ColumnClassificationEdit Add(params string[] codes) => new(null, codes, null, null);

    private async Task RunAtomicAsync(Func<CancellationToken, Task> action, CancellationToken ct)
    {
        await action(ct).ConfigureAwait(false);
        Interlocked.Increment(ref _commits);
    }
}
