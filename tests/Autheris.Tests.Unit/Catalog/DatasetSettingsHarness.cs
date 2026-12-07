namespace Autheris.Tests.Unit.Catalog;

using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Events;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Services;
using Autheris.Application.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Events;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using NSubstitute;

/// <summary>Service, in-memory settings store and fakes of the atomic dataset settings tests.</summary>
internal sealed class DatasetSettingsHarness
{
    public static readonly TableIdentifier Orders = new("sales", "dbo", "orders");

    public const string GovernancePolicy = "GovernanceAdmin";

    public ITableMetadataRepository Tables { get; } = Substitute.For<ITableMetadataRepository>();

    public IContainerOwnership Owners { get; } = Substitute.For<IContainerOwnership>();

    public InMemoryAuditWriter Audit { get; } = new();

    public RecordingGatewayBus Bus { get; } = new();

    public GovernanceStub Capabilities { get; } = new();

    public DatasetSettingsFakeStore Store { get; }

    public DatasetSettingsHarness(TableIdentifier? table = null, DatasetCatalogSettings? catalog = null, string state = "active")
    {
        var id = table ?? Orders;
        Store = new DatasetSettingsFakeStore(id, catalog, state) { Columns = ["id", "email", "region"] };
        Store.Install(Tables);
        Tables.GetActiveTableIdentifierAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<TableIdentifier>().Equals(id) && Store.Active ? id : (TableIdentifier?)null);
        Tables.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<TableIdentifier>().Equals(id) && Store.Active
                ? new TableMetadata
                {
                    Identifier = id,
                    Table = new Table { Id = Guid.NewGuid(), SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName },
                    Columns = Store.Columns!.Select(c => new TableColumn { ColumnName = c }).ToList()
                }
                : null);
    }

    public void OwnedBy(string sid) => Owners.IsAuthorizedApproverForTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>())
        .Returns(ci => ci.Arg<Sid>().Value == sid);

    public DatasetCatalogAdminService Service(TenancyShape shape = TenancyShape.Single, bool withCapabilities = true, IAuditWriter? audit = null)
        => new(
            Tables, Owners, audit ?? Audit,
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions
            {
                Tenancy = shape.Options(),
                Catalog = new DataCatalogOptions { MaxTagsPerDataset = 32 }
            }),
            TimeProvider.System,
            null,
            withCapabilities ? Capabilities : null,
            Bus);

    /// <summary>Global administrator (canonical ClusterAdmin); governance capacity is granted through <see cref="GovernanceStub"/>.</summary>
    public static ClaimsPrincipal Root() => Wp0.User("S-root", null, ["ClusterAdmin"]);

    /// <summary>Administrator of the default tenant (the catalog owner) with governance capacity.</summary>
    public static ClaimsPrincipal DefaultGovernance() => Wp0.User("S-defgov", null, ["GovernanceAdmin"]);

    /// <summary>Administrator of the default tenant without governance capacity (the capability source says no).</summary>
    public static ClaimsPrincipal NotGovernance() => Wp0.User("S-nogov", null, ["GovernanceAdmin"]);

    /// <summary>Governance administrator of another tenant than the catalog owner.</summary>
    public static ClaimsPrincipal TenantGovernance() => Wp0.User("S-tgov", "tenant-a", ["GovernanceAdmin"]);

    /// <summary>An owner of the dataset in the default tenant, no administrator.</summary>
    public static ClaimsPrincipal OwnerOnly() => Wp0.User("S-owner", null);

    public static ClaimsPrincipal Stranger() => Wp0.User("S-stranger", "tenant-a");

    public static DatasetCatalogEdit Edit(
        string? state = null,
        DatasetKeyEdit? keys = null,
        DatasetRequiredFilters? filters = null,
        IReadOnlyList<string>? replaceTags = null,
        string? stateReason = null) =>
        new(replaceTags, null, null, State: state, StateReason: stateReason, Keys: keys, RequiredFilters: filters);

    public static DatasetKeyEdit Keys(params string[] primaryKey) => new(primaryKey, []);

    public static DatasetRequiredFilters Filters(params string[] columns) => new(columns, []);

    public sealed class GovernanceStub : IGovernanceCapabilities
    {
        private readonly HashSet<string> _governance = new(["S-root", "S-defgov", "S-tgov"], StringComparer.Ordinal);

        public bool IsGovernance(ClaimsPrincipal? principal, TenantId tenant) =>
            principal?.FindFirst(ClaimTypes.PrimarySid)?.Value is { } sid && _governance.Contains(sid);

        public bool IsItAdmin(ClaimsPrincipal? principal, TenantId tenant) => false;

        public ValueTask<bool> IsOwnerMemberAsync(SecurityPrincipalContext principal, ContainerRef container, CancellationToken ct) => ValueTask.FromResult(false);

        public ValueTask<bool> CanClassifyAsync(SecurityPrincipalContext principal, ContainerRef container, TenantId objectTenant, CancellationToken ct) => ValueTask.FromResult(false);

        public bool CanEditPolicy(ClaimsPrincipal? principal, TenantId objectTenant) => IsGovernance(principal, objectTenant);
    }

    public sealed class RecordingGatewayBus : IGatewayEventBus
    {
        public List<IGatewayEvent> Published { get; } = [];

        public bool Fail { get; set; }

        public Task PublishAsync<TEvent>(TEvent @event, CancellationToken ct = default)
            where TEvent : IGatewayEvent
        {
            if (Fail)
            {
                throw new InvalidOperationException("bus down");
            }

            Published.Add(@event);
            return Task.CompletedTask;
        }

        public IDisposable Subscribe<TEvent>(Func<TEvent, CancellationToken, Task> handler)
            where TEvent : IGatewayEvent => throw new NotSupportedException();

        public IDisposable Subscribe(Type eventType, Func<IGatewayEvent, CancellationToken, Task> handler) => throw new NotSupportedException();
    }
}
