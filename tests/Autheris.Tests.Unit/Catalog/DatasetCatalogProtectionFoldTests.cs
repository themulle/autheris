namespace Autheris.Tests.Unit.Catalog;

using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Api;
using Autheris.Tests.Unit.Security;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>The table protection member of the catalog settings PATCH: one transaction with the other members, owner and administrator rules, audit.</summary>
[Trait("Category", "Security")]
public sealed class DatasetCatalogProtectionFoldTests
{
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private static readonly Sid OwnerGroup = new("S-1-5-21-1001-512");
    private static readonly Guid TableId = Guid.NewGuid();
    private static readonly Guid DomainId = Guid.NewGuid();
    private static readonly DateTimeOffset T0 = new(2026, 12, 8, 10, 0, 0, TimeSpan.Zero);

    private readonly IDatasetSettingsRepository _tables;
    private readonly List<string> _tableCalls = [];
    private Func<DatasetSettingsWrite, DatasetProtectionPart, Task<DatasetSettingsProtectionResult>>? _combined;
    private ObjectProtection? _tableProtection;
    private ProtectionClass _tableClass = ProtectionClass.Confidential;
    private readonly IContainerOwnership _owners = NullFake.Create<IContainerOwnership>((m, _) =>
        m.Name == nameof(IContainerOwnership.IsAuthorizedApproverForTableAsync) ? Task.FromResult(true) : NullFake.UseDefault);
    private readonly InMemoryAuditWriter _audit = new();
    private readonly RecordingAuditWriter _protectionAudit = new();
    private readonly IGovernanceDomainRepository _domains;
    private readonly DatasetSettingsFakeStore _store = new(Orders) { };
    private readonly List<DatasetProtectionPart> _parts = [];
    private readonly DatasetCatalogAdminService _service;

    public DatasetCatalogProtectionFoldTests(ProtectionClass? stored = null)
    {
        var metadata = new TableMetadata
        {
            Identifier = Orders,
            Table = new Table { Id = TableId, SourceName = "sales", SchemaName = "dbo", TableName = "orders", IsActive = true },
            Columns = [new TableColumn { ColumnName = "email" }]
        };
        var domainTables = new InMemoryTableMetadataRepository();
        domainTables.Add(metadata);

        var domain = new GovernanceDomain(DomainId, "Sales", null, null, OwnerGroup, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, false, 1, T0, T0);
        var container = new ContainerDefaults(new ContainerRef(ContainerKind.Domain, DomainId), OwnerGroup, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, IsValid: true);
        _domains = NullFake.Create<IGovernanceDomainRepository>((m, _) => m.Name switch
        {
            nameof(IGovernanceDomainRepository.GetAsync) => Task.FromResult<GovernanceDomain?>(domain),
            nameof(IGovernanceDomainRepository.GetContainerForTableAsync) => Task.FromResult(container),
            nameof(IGovernanceDomainRepository.GetProtectionAsync) =>
                Task.FromResult<(ObjectProtection?, IReadOnlyDictionary<string, ObjectProtection>)>(
                    (new ObjectProtection(_tableClass), new Dictionary<string, ObjectProtection>())),
            _ => NullFake.UseDefault
        });

        var caps = new GovernanceCapabilities(domainRepository: _domains);
        var policy = new AccessPolicySettingsProvider(
            new EmptyPolicyRepo(), Options.Create(new AccessPolicyOptions()), _audit, new FakeTimeProvider(T0));
        var protection = new GovernanceDomainService(
            _domains, domainTables, NullFake.Create<IConsentRepository>(), _protectionAudit, caps, policy,
            timeProvider: new FakeTimeProvider(T0), columnStore: new LegacyRepositoryTableStore(_domains));

        _tables = NullFake.Create<IDatasetSettingsRepository>((m, args) =>
        {
            _tableCalls.Add(m.Name);
            return m.Name switch
            {
                nameof(IDatasetSettingsRepository.GetActiveTableIdentifierAsync) =>
                    Task.FromResult(((TableIdentifier)args![0]!).Equals(Orders) ? Orders : (TableIdentifier?)null),
                nameof(IDatasetSettingsRepository.GetTableProtectionAsync) =>
                    Task.FromResult(_tableProtection),
                nameof(IDatasetSettingsRepository.GetTableMetadataAsync) => Task.FromResult<TableMetadata?>(metadata),
                nameof(IDatasetSettingsRepository.GetDatasetSettingsAsync) =>
                    Task.FromResult(_store.Read((TableIdentifier)args![0]!, (bool)args[1]!)),
                nameof(IDatasetSettingsRepository.ApplyDatasetSettingsAsync) =>
                    Task.FromResult(_store.Apply((DatasetSettingsWrite)args![0]!)),
                nameof(IDatasetSettingsRepository.ApplyDatasetSettingsWithProtectionAsync) =>
                    _combined!((DatasetSettingsWrite)args![0]!, (DatasetProtectionPart)args[1]!),
                _ => NullFake.UseDefault
            };
        });

        _service = new DatasetCatalogAdminService(
            _tables, _owners, _audit,
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions()),
            new FakeTimeProvider(T0),
            capabilities: caps,
            protection: protection);
    }

    private sealed class RecordingAuditWriter : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public bool Fail { get; set; }

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (Fail)
            {
                return Task.FromException(new AuditUnavailableException());
            }

            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
    }

    private sealed class EmptyPolicyRepo : IAccessPolicySettingsRepository
    {
        public Task<StoredAccessPolicy?> GetAsync(CancellationToken ct = default) => Task.FromResult<StoredAccessPolicy?>(null);
        public Task<AccessPolicyWriteResult> UpsertAsync(AccessPolicyUpdate settings, int expectedVersion, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeleteIfVersionAsync(int expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private static (System.Security.Claims.ClaimsPrincipal Principal, SecurityPrincipalContext Context) Caller(string sid, bool ownerGroup)
    {
        var http = GovernanceDomainEndpointsAuthorizationTests.HttpFor(sid, "Consumer", ownerGroup ? new HashSet<Sid> { OwnerGroup } : null);
        return (http.User, http.GetSecurityContext());
    }

    private void CombinedWriteRuns(ColumnWriteOutcome outcome, bool protectionRejected = false) =>
        _combined = async (write, part) =>
        {
            _parts.Add(part);
            var change = _store.Apply(write);
            var result = new TableProtectionWriteResult(outcome, new ObjectProtection(ProtectionClass.Secret, null, "ADMIN"), "ADMIN", [], []);
            if (change is { Status: not DatasetSettingsWriteStatus.Written })
            {
                // a refused settings write leaves the protection part unevaluated, like the store
                return new DatasetSettingsProtectionResult(change, null);
            }

            if (!protectionRejected && outcome == ColumnWriteOutcome.Applied && !part.Write.DryRun && part.Applied is { } applied)
            {
                await applied(result, default);
            }

            return new DatasetSettingsProtectionResult(change, result, protectionRejected);
        };

    private static DatasetCatalogEdit Lower(SecurityPrincipalContext context) =>
        new(null, null, null, Protection: new DatasetProtectionEdit(ProtectionClass.Internal, null)) { CallerContext = context };

    [Fact]
    public async Task NonOwner_Cannot_Lower_Secret_And_Nothing_Is_Written()
    {
        _tableClass = ProtectionClass.Secret;
        var (principal, context) = Caller("S-1-5-21-1001-30", ownerGroup: false);
        CombinedWriteRuns(ColumnWriteOutcome.Applied);

        var result = await _service.ApplyAsync(principal, "sales.dbo.orders", Lower(context), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        _tableCalls.ShouldNotContain(nameof(IDatasetSettingsRepository.ApplyDatasetSettingsWithProtectionAsync));
        _tableCalls.ShouldNotContain(nameof(IDatasetSettingsRepository.ApplyDatasetSettingsAsync));
        _protectionAudit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Owner_May_Lower_A_Class_Below_Secret_With_One_Combined_Write_And_A_Source_Stamped_Audit()
    {
        var (principal, context) = Caller("S-1-5-21-1001-30", ownerGroup: true);
        CombinedWriteRuns(ColumnWriteOutcome.Applied);

        var result = await _service.ApplyAsync(
            principal, "sales.dbo.orders",
            new DatasetCatalogEdit(["pii"], null, null, Protection: new DatasetProtectionEdit(ProtectionClass.Internal, null)) { CallerContext = context },
            "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        var part = _parts.ShouldHaveSingleItem();
        part.Write.Source.ShouldBe("OWNER");
        part.Write.Protection.Class.ShouldBe(ProtectionClass.Internal);
        // the required audit entry was written inside the combined write (before its commit), with the writer source
        var entry = _protectionAudit.Entries.Single(e => e.EventType == AuditEventTypes.ProtectionClassChanged);
        entry.DetailsJson.ShouldContain("\"source\":\"OWNER\"");
        entry.DetailsJson.ShouldContain("\"previousSource\":\"ADMIN\"");
    }

    /// <summary>Only an approved classification proposal lowers Secret; the settings do not, whoever writes them.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Secret_Is_Not_Lowered_Through_The_Settings_And_Nothing_Is_Written(bool administrator)
    {
        _tableClass = ProtectionClass.Secret;
        var http = GovernanceDomainEndpointsAuthorizationTests.HttpFor("S-1-5-21-1001-10", "GovernanceAdmin");
        var (principal, context) = administrator ? (http.User, http.GetSecurityContext()) : Caller("S-1-5-21-1001-30", ownerGroup: true);
        CombinedWriteRuns(ColumnWriteOutcome.Applied);

        var result = await _service.ApplyAsync(principal, "sales.dbo.orders", Lower(context), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.InvalidRequest);
        _parts.ShouldBeEmpty();
        _protectionAudit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Rejected_Protection_Part_Leaves_Nothing_Written_And_No_Audit()
    {
        var (principal, context) = Caller("S-1-5-21-1001-30", ownerGroup: true);
        CombinedWriteRuns(ColumnWriteOutcome.ColumnNotFound, protectionRejected: true);

        var result = await _service.ApplyAsync(principal, "sales.dbo.orders", Lower(context), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        _protectionAudit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Audit_Failure_Inside_The_Combined_Write_Propagates_So_The_Store_Rolls_Back()
    {
        var (principal, context) = Caller("S-1-5-21-1001-30", ownerGroup: true);
        CombinedWriteRuns(ColumnWriteOutcome.Applied);
        _protectionAudit.Fail = true;

        // the failure is thrown from the in-transaction callback; the SQL store turns it into a rollback and the caller sees Unavailable, never success
        var result = await _service.ApplyAsync(principal, "sales.dbo.orders", Lower(context), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
    }

    [Fact]
    public async Task Administrator_May_Lower_A_Class_Below_Secret_And_The_Write_Is_Stamped_Admin()
    {
        var http = GovernanceDomainEndpointsAuthorizationTests.HttpFor("S-1-5-21-1001-10", "GovernanceAdmin");
        CombinedWriteRuns(ColumnWriteOutcome.Applied);

        var result = await _service.ApplyAsync(http.User, "sales.dbo.orders", Lower(http.GetSecurityContext()), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _parts.ShouldHaveSingleItem().Write.Source.ShouldBe("ADMIN");
        result.Protection.ShouldNotBeNull().Effective.TableClass.ShouldBe(ProtectionClass.Internal);
    }

    [Fact]
    public async Task DryRun_With_Protection_Writes_Nothing_Audits_Nothing_And_Reports_The_Outcome()
    {
        var (principal, context) = Caller("S-1-5-21-1001-30", ownerGroup: true);
        CombinedWriteRuns(ColumnWriteOutcome.Applied);

        var result = await _service.ApplyAsync(principal, "sales.dbo.orders", Lower(context), "admin", default, dryRun: true);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        result.Protection.ShouldNotBeNull();
        var part = _parts.ShouldHaveSingleItem();
        part.Write.DryRun.ShouldBeTrue();
        _store.Writes.ShouldAllBe(w => w.DryRun);
        _protectionAudit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task StaleIfMatch_Is_Refused_And_Neither_Part_Is_Written()
    {
        var (principal, context) = Caller("S-1-5-21-1001-30", ownerGroup: true);
        CombinedWriteRuns(ColumnWriteOutcome.Applied);

        var stale = await _service.ApplyAsync(principal, "sales.dbo.orders", Lower(context) with { IfMatch = ["stale"] }, "admin", default);
        var current = await _service.ApplyAsync(principal, "sales.dbo.orders", Lower(context) with { IfMatch = [_store.ETag] }, "admin", default);

        stale.Outcome.ShouldBe(DatasetCatalogOutcome.PreconditionFailed);
        current.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _protectionAudit.Entries.Count(e => e.EventType == AuditEventTypes.ProtectionClassChanged).ShouldBe(1);
    }

    [Fact]
    public async Task EntityTag_And_Response_Follow_The_Table_Protection_Row()
    {
        var (principal, _) = Caller("S-1-5-21-1001-30", ownerGroup: true);

        var initial = await _service.GetAsync(principal, "sales.dbo.orders", default);
        _tableProtection = new ObjectProtection(ProtectionClass.Internal, null, "OWNER");
        var afterWrite = await _service.GetAsync(principal, "sales.dbo.orders", default);

        initial.Snapshot!.Protection.ShouldBeNull();
        afterWrite.ETag.ShouldNotBe(initial.ETag);
        afterWrite.Snapshot!.Protection!.Class.ShouldBe(ProtectionClass.Internal);
    }
}
