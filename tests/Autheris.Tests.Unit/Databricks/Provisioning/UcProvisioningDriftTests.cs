namespace Autheris.Tests.Unit.Databricks.Provisioning;

using System.Collections.Concurrent;
using System.Diagnostics;
using Autheris.Application.Governance.Provisioning;
using Autheris.Application.Runtime.Hosting;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.Provisioning.UcProvisioningScenario;

/// <summary>
/// Issue #1122 (drift): a missing Autheris privilege is re-applied; foreign privileges on managed tables and schemas are reported
/// once while they stand and never removed; privileges that a consent, Autheris or a configured principal accounts for are not foreign.
/// </summary>
[Trait("Category", "Security")]
[Collection(UcProvisioningScenario.ReconcilerCollection)]
public sealed class UcProvisioningDriftTests
{
    private const string Table = "main.sales.orders";
    private const string Schema = "main.sales";

    private readonly FakeTimeProvider _time = new(DateTimeOffset.Parse("2026-11-27T10:00:00Z"));
    private readonly FakeUcStore _store = new();
    private readonly FakeUcClient _client = new();
    private readonly FakeUcContext _context = new();
    private readonly UcProvisioningState _state = new();
    private readonly StaticOptionsMonitor<GatewayOptions> _options = new(Options());

    public UcProvisioningDriftTests()
    {
        _context.Tables[TableId()] = Facts();
        _client.Principals[GroupOid] = Group("analysts");
        _client.CatalogAccess.Add("analysts");
        _store.Consents.Add(Grant(_time.GetUtcNow()));
    }

    private Task RunAsync() =>
        new UcProvisioningReconciler(_options, _store, _client, _context, NullLogger<UcProvisioningReconciler>.Instance, _time, _state)
            .ExecuteAsync(new ClusterJobContext(1, null!), CancellationToken.None);

    private async Task RunAfterIntervalAsync()
    {
        _time.Advance(UcProvisioningReconciler.DriftCheckInterval + TimeSpan.FromSeconds(1));
        await RunAsync();
    }

    private int DriftAudits(string decision) =>
        _store.Audit.Count(a => a.EventType == AuditEventTypes.GrantProvisioningDrift && a.Decision == decision);

    [Fact]
    public async Task Missing_autheris_privilege_is_reapplied_and_confirmed()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "analysts").Clear();

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "analysts", UcPrivileges.Select).ShouldBeTrue();
        DriftAudits("MISSING").ShouldBe(1);
        _store.Audit.Count(a => a.EventType == AuditEventTypes.GrantProvisioned && a.Decision == "APPLIED").ShouldBe(3);
        _store.Ledger.Values.ShouldAllBe(e => e.State == UcLedgerState.Applied);
    }

    [Fact]
    public async Task Drift_is_read_once_per_interval()
    {
        await RunAsync();
        _client.Calls.Clear();

        await RunAsync();
        _client.Calls.ShouldNotContain(c => c.StartsWith("get:", StringComparison.Ordinal));

        await RunAfterIntervalAsync();
        _client.Calls.Count(c => c.StartsWith("get:", StringComparison.Ordinal)).ShouldBe(2);
    }

    [Fact]
    public async Task Foreign_privilege_is_reported_once_kept_and_reported_again_after_it_came_back()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");

        await RunAfterIntervalAsync();
        await RunAfterIntervalAsync();
        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        DriftAudits("FOREIGN").ShouldBe(1);

        _client.Set(UcSecurableType.Table, Table, "intruders").Clear();
        await RunAfterIntervalAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        await RunAfterIntervalAsync();

        DriftAudits("FOREIGN").ShouldBe(2);
        _store.Audit.ShouldAllBe(a => !a.DetailsJson.Contains("intruders") && !a.TargetTable.Contains("intruders"));
    }

    [Fact]
    public async Task Foreign_privilege_on_a_managed_schema_is_reported()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Schema, Schema, "intruders").Add("SELECT");

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Schema, Schema, "intruders", "SELECT").ShouldBeTrue();
        DriftAudits("FOREIGN").ShouldBe(1);
    }

    [Fact]
    public async Task Privileges_accounted_for_are_never_foreign()
    {
        // A privilege held before Autheris that satisfies the consent, and the provisioning principal's own privilege.
        _client.Set(UcSecurableType.Table, Table, "analysts").Add(UcPrivileges.Select);
        _client.Set(UcSecurableType.Table, Table, "prov-sp").Add("MANAGE");
        await RunAsync();

        await RunAfterIntervalAsync();

        DriftAudits("FOREIGN").ShouldBe(0);
    }

    [Fact]
    public async Task Unconfirmed_rename_is_neither_repaired_nor_reported()
    {
        await RunAsync();

        // The group now resolves to another name, and the privilege is not visible under either name.
        _client.Principals[GroupOid] = Group("analysts-eu");
        _client.Set(UcSecurableType.Table, Table, "analysts").Clear();
        _client.Calls.Clear();
        await RunAfterIntervalAsync();

        _client.Calls.ShouldNotContain(c => c.StartsWith("patch:", StringComparison.Ordinal));
        DriftAudits("MISSING").ShouldBe(0);
        DriftAudits("FOREIGN").ShouldBe(0);
    }

    [Fact]
    public async Task No_drift_check_in_dry_run()
    {
        await RunAsync();
        _options.CurrentValue = Options(DatabricksProvisioningMode.DryRun);
        _client.Calls.Clear();

        await RunAfterIntervalAsync();

        _client.Calls.ShouldNotContain(c => c.StartsWith("get:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DriftCheck_10kSecurables_AvoidsQuadraticScaling_AndLoadsAccountedOncePerCycle()
    {
        var tablesBySource = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["dbx-a"] = 3500,
            ["dbx-b"] = 3500,
            ["dbx-c"] = 3000
        };
        var now = DateTimeOffset.Parse("2026-11-27T10:00:00Z");
        var time = new FakeTimeProvider(now);
        var state = new UcProvisioningState();
        var store = new ScaleUcStore();
        var client = new ScaleUcClient();
        var context = new FakeUcContext();

        client.Principals[GroupOid] = Group("analysts");
        client.CatalogAccess.Add("analysts");

        var connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase);
        foreach (var (src, tableCount) in tablesBySource)
        {
            connections[src] = new DataSourceConnectionOptions
            {
                Provider = "databricks",
                Databricks = new DatabricksDataSourceOptions
                {
                    Host = DatabricksTestSupport.Host,
                    WarehouseId = "wh-" + src,
                    Catalog = "main",
                    Auth = new DatabricksAuthOptions(),
                    Provisioning = new DatabricksProvisioningOptions
                    {
                        Mode = DatabricksProvisioningMode.Enforce,
                        DriftMode = src == "dbx-a" ? DatabricksDriftMode.Revert : DatabricksDriftMode.Report,
                        Tenant = Tenant.Value,
                        AllowedSchemas = ["main.sales"],
                        Auth = new DatabricksAuthOptions { ClientId = "prov-sp", ClientSecretRef = "kv://prov" }
                    }
                }
            };

            var schemaKey = new UcPrivilegeKey(UcSecurableType.Schema, "main.sales", GroupOid, UcPrivileges.UseSchema);
            store.Ledger[(src, schemaKey)] = new UcLedgerEntry
            {
                DataSource = src,
                SecurableType = UcSecurableType.Schema,
                FullName = "main.sales",
                PrincipalExternalId = GroupOid,
                Principal = "analysts",
                Privilege = UcPrivileges.UseSchema,
                State = UcLedgerState.Applied,
                AppliedAt = now,
                VerifiedAt = now,
                CreatedAt = now,
                UpdatedAt = now
            };
            client.Permissions[(UcSecurableType.Schema, "main.sales")] = [new UcPrivilegeAssignment("analysts", [UcPrivileges.UseSchema])];

            for (var i = 0; i < tableCount; i++)
            {
                var tableName = $"orders_{i:D5}";
                var fullName = $"main.sales.{tableName}";
                var tid = new TableIdentifier(src, "sales", tableName);
                var tableFacts = Facts(tableName);
                context.Tables[tid] = new UcTableFacts(
                    new TableMetadata
                    {
                        Table = new Table { Id = Guid.NewGuid(), SourceType = "Databricks", SourceName = src, SchemaName = "sales", TableName = tableName },
                        Identifier = tid,
                        Columns = tableFacts.Table!.Columns
                    },
                    tableFacts.Protection,
                    false);

                var consent = new Consent
                {
                    TableIdentifier = tid,
                    DataSource = src,
                    Effect = ConsentEffect.Allow,
                    TenantId = Tenant,
                    GranteeType = GranteeType.Group,
                    GranteeSid = new Sid(GroupOid),
                    GrantKind = PermissionGrantKind.Data,
                    ValidFrom = now.AddDays(-1),
                    ValidTo = now.AddDays(30)
                };
                store.Consents.Add(consent);

                var key = new UcPrivilegeKey(UcSecurableType.Table, fullName, GroupOid, UcPrivileges.Select);
                store.Ledger[(src, key)] = new UcLedgerEntry
                {
                    DataSource = src,
                    SecurableType = UcSecurableType.Table,
                    FullName = fullName,
                    PrincipalExternalId = GroupOid,
                    Principal = "analysts",
                    Privilege = UcPrivileges.Select,
                    State = UcLedgerState.Applied,
                    AppliedAt = now,
                    VerifiedAt = now,
                    CreatedAt = now,
                    UpdatedAt = now
                };
                client.Permissions[(UcSecurableType.Table, fullName)] = [new UcPrivilegeAssignment("analysts", [UcPrivileges.Select])];
            }
        }

        // Seed 100 stale revert failures on dbx-a (resolved foreign findings on orders_00000..00099) and 1 unresolved on an unvisited table.
        for (var i = 0; i < 100; i++)
        {
            var fn = $"main.sales.orders_{i:D5}";
            var slot = $"dbx-a|{fn}|MODIFY|stale-user";
            state.RevertFailures[slot] = (2, now.AddMinutes(10));
            state.RevertFailureIndex.GetOrAdd(("dbx-a", fn), _ => new HashSet<string>(StringComparer.Ordinal)).Add(slot);
        }

        var keepSlot = "dbx-a|main.sales.unvisited_table|MODIFY|still-there";
        state.RevertFailures[keepSlot] = (2, now.AddMinutes(10));
        state.RevertFailureIndex.GetOrAdd(("dbx-a", "main.sales.unvisited_table"), _ => new HashSet<string>(StringComparer.Ordinal)).Add(keepSlot);

        var opts = new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Connections = connections }
        });
        var reconciler = new UcProvisioningReconciler(opts, store, client, context, NullLogger<UcProvisioningReconciler>.Instance, time, state);

        var sw = Stopwatch.StartNew();
        await reconciler.ExecuteAsync(new ClusterJobContext(1, null!), CancellationToken.None);
        sw.Stop();

        sw.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(15), "10k securables drift check must scale linearly, not quadratically.");
        // 1 call in AccountedPrincipalsAsync (shared across all 3 data sources) + 1 call in CountOrphanedRowsAsync.
        store.ListLedgerDataSourcesCalls.ShouldBe(2, "AccountedPrincipals must load ledger data sources once per cycle across all 3 data sources.");
        store.ListLedgerCallsBySource["dbx-b"].ShouldBe(3);
        store.ListLedgerCallsBySource["dbx-c"].ShouldBe(3);
        state.RevertFailures.Count.ShouldBe(1);
        state.RevertFailures.ContainsKey(keepSlot).ShouldBeTrue();
        client.DriftPermissionsCount.ShouldBe(10000 + tablesBySource.Count);
    }

    [Fact]
    public async Task DriftCheck_BoundsConcurrentGetPermissionsCalls()
    {
        const int tableCount = 32;
        var now = DateTimeOffset.Parse("2026-11-27T10:00:00Z");
        var time = new FakeTimeProvider(now);
        var state = new UcProvisioningState();
        var store = new ScaleUcStore();
        var client = new ConcurrentTrackingUcClient(expectedBarrierCount: 8);
        var context = new FakeUcContext();

        client.Principals[GroupOid] = Group("analysts");
        client.CatalogAccess.Add("analysts");

        var schemaKey = new UcPrivilegeKey(UcSecurableType.Schema, "main.sales", GroupOid, UcPrivileges.UseSchema);
        store.Ledger[(Source, schemaKey)] = new UcLedgerEntry
        {
            DataSource = Source,
            SecurableType = UcSecurableType.Schema,
            FullName = "main.sales",
            PrincipalExternalId = GroupOid,
            Principal = "analysts",
            Privilege = UcPrivileges.UseSchema,
            State = UcLedgerState.Applied,
            AppliedAt = now,
            VerifiedAt = now,
            CreatedAt = now,
            UpdatedAt = now
        };
        client.Permissions[(UcSecurableType.Schema, "main.sales")] = [new UcPrivilegeAssignment("analysts", [UcPrivileges.UseSchema])];

        for (var i = 0; i < tableCount; i++)
        {
            var tableName = $"orders_{i:D2}";
            var fullName = $"main.sales.{tableName}";
            var tid = TableId(tableName);
            context.Tables[tid] = Facts(tableName);
            store.Consents.Add(Grant(now, tableName));
            var key = new UcPrivilegeKey(UcSecurableType.Table, fullName, GroupOid, UcPrivileges.Select);
            store.Ledger[(Source, key)] = new UcLedgerEntry
            {
                DataSource = Source,
                SecurableType = UcSecurableType.Table,
                FullName = fullName,
                PrincipalExternalId = GroupOid,
                Principal = "analysts",
                Privilege = UcPrivileges.Select,
                State = UcLedgerState.Applied,
                AppliedAt = now,
                VerifiedAt = now,
                CreatedAt = now,
                UpdatedAt = now
            };
            client.Permissions[(UcSecurableType.Table, fullName)] = [new UcPrivilegeAssignment("analysts", [UcPrivileges.Select])];
        }

        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var reconciler = new UcProvisioningReconciler(_options, store, client, context, NullLogger<UcProvisioningReconciler>.Instance, time, state);
        await reconciler.ExecuteAsync(new ClusterJobContext(1, null!), timeoutCts.Token);

        client.DriftGetCalls.ShouldBe(tableCount + 1);
        client.MaxInFlight.ShouldBeGreaterThan(1);
        client.MaxInFlight.ShouldBeLessThanOrEqualTo(8);
    }

    // Helper types placed after all [Fact]/[Theory] methods so SecurityTestInventoryTests records outer class FQN cleanly.
    private sealed class ScaleUcStore : IUcProvisioningStore
    {
        private readonly Dictionary<string, List<Consent>> _consentsBySource = new(StringComparer.OrdinalIgnoreCase);
        public List<Consent> Consents { get; } = [];
        public Dictionary<(string Source, UcPrivilegeKey Key), UcLedgerEntry> Ledger { get; } = [];
        public int ListLedgerDataSourcesCalls { get; private set; }
        public Dictionary<string, int> ListLedgerCallsBySource { get; } = new(StringComparer.OrdinalIgnoreCase);

        private void EnsureConsentIndex()
        {
            if (_consentsBySource.Count == 0 && Consents.Count > 0)
            {
                foreach (var c in Consents)
                {
                    if (!_consentsBySource.TryGetValue(c.TableIdentifier.Domain, out var list))
                    {
                        list = [];
                        _consentsBySource[c.TableIdentifier.Domain] = list;
                    }
                    list.Add(c);
                }
            }
        }

        public Task<IReadOnlyList<Consent>> ListTableConsentsAsync(TenantId tenant, string dataSource, DateTimeOffset now, CancellationToken ct)
        {
            EnsureConsentIndex();
            return Task.FromResult<IReadOnlyList<Consent>>(
                _consentsBySource.TryGetValue(dataSource, out var list) ? list : []);
        }

        public Task<IReadOnlyList<TenantId>> ListConsentTenantsAsync(string dataSource, DateTimeOffset now, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<TenantId>>([Tenant]);

        public Task<IReadOnlyList<UcLedgerEntry>> ListLedgerAsync(string dataSource, CancellationToken ct)
        {
            ListLedgerCallsBySource[dataSource] = ListLedgerCallsBySource.TryGetValue(dataSource, out var count) ? count + 1 : 1;
            var result = new List<UcLedgerEntry>();
            foreach (var (key, entry) in Ledger)
            {
                if (string.Equals(key.Source, dataSource, StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(entry);
                }
            }

            return Task.FromResult<IReadOnlyList<UcLedgerEntry>>(result);
        }

        public Task<IReadOnlyList<string>> ListLedgerDataSourcesAsync(CancellationToken ct)
        {
            ListLedgerDataSourcesCalls++;
            return Task.FromResult<IReadOnlyList<string>>(Ledger.Keys.Select(k => k.Source).Distinct(StringComparer.OrdinalIgnoreCase).ToList());
        }

        public Task ClaimFenceAsync(string dataSource, long fencingToken, CancellationToken ct) => Task.CompletedTask;
        public Task<IReadOnlyList<UcRevertIntent>> ListRevertIntentsAsync(string dataSource, CancellationToken ct) => Task.FromResult<IReadOnlyList<UcRevertIntent>>([]);
        public Task SaveRevertIntentAsync(string dataSource, long fencingToken, UcRevertIntent intent, IReadOnlyList<AuditLogEntry> audit, CancellationToken ct) => Task.CompletedTask;
        public Task CompleteRevertIntentAsync(string dataSource, long fencingToken, Guid intentId, IReadOnlyList<AuditLogEntry> audit, CancellationToken ct) => Task.CompletedTask;
        public Task SaveLedgerAsync(string dataSource, long fencingToken, IReadOnlyList<UcLedgerEntry> entries, IReadOnlyList<AuditLogEntry> audit, CancellationToken ct) => Task.CompletedTask;
        public Task DeleteLedgerAsync(string dataSource, long fencingToken, IReadOnlyList<UcLedgerEntry> entries, IReadOnlyList<AuditLogEntry> audit, CancellationToken ct) => Task.CompletedTask;
        public Task<IReadOnlyList<TenantId>> ListFeedbackTenantsAsync(string dataSource, CancellationToken ct) => Task.FromResult<IReadOnlyList<TenantId>>([]);
        public Task<IReadOnlyList<UcGrantFeedback>> ListFeedbackAsync(TenantId tenant, string dataSource, CancellationToken ct) => Task.FromResult<IReadOnlyList<UcGrantFeedback>>([]);
        public Task<IReadOnlyDictionary<Guid, UcGrantFeedback>> GetFeedbackAsync(TenantId tenant, IReadOnlyCollection<Guid> consentIds, CancellationToken ct) =>
            Task.FromResult<IReadOnlyDictionary<Guid, UcGrantFeedback>>(new Dictionary<Guid, UcGrantFeedback>());
        public Task SaveFeedbackAsync(TenantId tenant, string dataSource, long fencingToken, IReadOnlyList<UcGrantFeedback> rows, IReadOnlyList<AuditLogEntry> audit, IReadOnlyList<UcFeedbackEvent> events, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class ScaleUcClient : IUnityCatalogPermissionsClient
    {
        public Dictionary<(UcSecurableType, string), IReadOnlyList<UcPrivilegeAssignment>> Permissions { get; } = [];
        public Dictionary<string, UcPrincipalResolution> Principals { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> CatalogAccess { get; } = new(StringComparer.Ordinal);
        public int DriftPermissionsCount { get; private set; }

        public Task<IReadOnlyList<UcPrivilegeAssignment>> GetPermissionsAsync(string dataSource, UcSecurableType type, string fullName, CancellationToken ct)
        {
            if (type != UcSecurableType.Catalog)
            {
                DriftPermissionsCount++;
            }

            return Task.FromResult(Permissions.TryGetValue((type, fullName), out var list) ? list : (IReadOnlyList<UcPrivilegeAssignment>)[]);
        }

        public Task<IReadOnlyList<UcPrivilegeAssignment>> UpdatePermissionsAsync(string dataSource, UcSecurableType type, string fullName, IReadOnlyList<UcPermissionChange> changes, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<UcPrivilegeAssignment>>([]);

        public Task<bool> HasEffectivePrivilegeAsync(string dataSource, UcSecurableType type, string fullName, string principal, IReadOnlyCollection<string> privileges, CancellationToken ct) =>
            Task.FromResult(CatalogAccess.Contains(principal));

        public Task<UcPrincipalResolution> ResolvePrincipalAsync(string dataSource, GranteeType type, string externalId, CancellationToken ct) =>
            Task.FromResult(Principals.TryGetValue(externalId, out var res) ? res : UcPrincipalResolution.NotFound);
    }

    private sealed class ConcurrentTrackingUcClient(int expectedBarrierCount) : IUnityCatalogPermissionsClient
    {
        private int _inFlight;
        private int _maxInFlight;
        private int _driftGetCalls;
        private readonly TaskCompletionSource _barrier = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ConcurrentDictionary<(UcSecurableType, string), IReadOnlyList<UcPrivilegeAssignment>> Permissions { get; } = new();
        public Dictionary<string, UcPrincipalResolution> Principals { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> CatalogAccess { get; } = new(StringComparer.Ordinal);
        public int MaxInFlight => Volatile.Read(ref _maxInFlight);
        public int DriftGetCalls => Volatile.Read(ref _driftGetCalls);

        public async Task<IReadOnlyList<UcPrivilegeAssignment>> GetPermissionsAsync(string dataSource, UcSecurableType type, string fullName, CancellationToken ct)
        {
            if (type == UcSecurableType.Catalog)
            {
                return Permissions.TryGetValue((type, fullName), out var catList) ? catList : [];
            }

            var callNumber = Interlocked.Increment(ref _driftGetCalls);
            var active = Interlocked.Increment(ref _inFlight);
            while (true)
            {
                var observed = Volatile.Read(ref _maxInFlight);
                if (active <= observed || Interlocked.CompareExchange(ref _maxInFlight, active, observed) == observed)
                {
                    break;
                }
            }

            try
            {
                if (callNumber <= expectedBarrierCount)
                {
                    if (active >= expectedBarrierCount)
                    {
                        _barrier.TrySetResult();
                    }

                    await _barrier.Task.WaitAsync(ct).ConfigureAwait(false);
                }

                return Permissions.TryGetValue((type, fullName), out var list) ? list : [];
            }
            finally
            {
                Interlocked.Decrement(ref _inFlight);
            }
        }

        public Task<IReadOnlyList<UcPrivilegeAssignment>> UpdatePermissionsAsync(string dataSource, UcSecurableType type, string fullName, IReadOnlyList<UcPermissionChange> changes, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<UcPrivilegeAssignment>>([]);

        public Task<bool> HasEffectivePrivilegeAsync(string dataSource, UcSecurableType type, string fullName, string principal, IReadOnlyCollection<string> privileges, CancellationToken ct) =>
            Task.FromResult(CatalogAccess.Contains(principal));

        public Task<UcPrincipalResolution> ResolvePrincipalAsync(string dataSource, GranteeType type, string externalId, CancellationToken ct) =>
            Task.FromResult(Principals.TryGetValue(externalId, out var res) ? res : UcPrincipalResolution.NotFound);
    }
}
