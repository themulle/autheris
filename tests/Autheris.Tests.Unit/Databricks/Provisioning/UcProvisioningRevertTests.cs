namespace Autheris.Tests.Unit.Databricks.Provisioning;

using Autheris.Application.Governance.Provisioning;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.Provisioning.UcProvisioningScenario;

/// <summary>
/// Issue #1244: <c>DriftMode = Revert</c> removes foreign privileges on managed tables only, never on schemas, never of a configured
/// principal and never where a consent may account for them; the removal is announced by a fenced audit entry, confirmed by a read
/// and audited as reverted or failed.
/// </summary>
[Trait("Category", "Security")]
[Collection(UcProvisioningScenario.ReconcilerCollection)]
public sealed class UcProvisioningRevertTests
{
    private const string Table = "main.sales.orders";
    private const string Schema = "main.sales";

    private readonly FakeTimeProvider _time = new(DateTimeOffset.Parse("2026-11-27T10:00:00Z"));
    private readonly FakeUcStore _store = new();
    private readonly FakeUcClient _client = new();
    private readonly FakeUcContext _context = new();
    private readonly UcProvisioningState _state = new();
    private readonly StaticOptionsMonitor<GatewayOptions> _options = new(Options(drift: DatabricksDriftMode.Revert, queryClientId: "query-sp"));

    public UcProvisioningRevertTests()
    {
        _context.Tables[TableId()] = Facts();
        _context.Tables[TableId("customers")] = Facts("customers");
        _client.Principals[GroupOid] = Group("analysts");
        _client.CatalogAccess.Add("analysts");
        _store.Consents.Add(Grant(_time.GetUtcNow()));
    }

    private DateTimeOffset Now => _time.GetUtcNow();

    private Task RunAsync() =>
        new UcProvisioningReconciler(_options, _store, _client, _context, NullLogger<UcProvisioningReconciler>.Instance, _time, _state)
            .ExecuteAsync(new ClusterJobContext(1, null!), CancellationToken.None);

    private async Task RunAfterIntervalAsync()
    {
        _time.Advance(UcProvisioningReconciler.DriftCheckInterval + TimeSpan.FromSeconds(1));
        await RunAsync();
    }

    private int Audits(string eventType, string decision) =>
        _store.Audit.Count(a => a.EventType == eventType && a.Decision == decision);

    private int Reverted => Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTED");

    [Fact]
    public async Task Foreign_privilege_on_a_managed_table_is_removed_confirmed_and_audited()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeFalse();
        Audits(AuditEventTypes.GrantProvisioningDrift, "FOREIGN").ShouldBe(1);
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(1);
        Reverted.ShouldBe(1);
        _client.Holds(UcSecurableType.Table, Table, "analysts", UcPrivileges.Select).ShouldBeTrue();
        _store.Audit.ShouldAllBe(a => !a.DetailsJson.Contains("intruders") && !a.TargetTable.Contains("intruders"));

        // The intent is written before the removal.
        var intent = _store.Audit.FindIndex(a => a.Decision == "REVERTING");
        var done = _store.Audit.FindIndex(a => a.Decision == "REVERTED");
        intent.ShouldBeLessThan(done);
    }

    [Fact]
    public async Task Foreign_privilege_that_comes_back_is_reverted_again()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        await RunAfterIntervalAsync();

        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeFalse();
        Reverted.ShouldBe(2);
        Audits(AuditEventTypes.GrantProvisioningDrift, "FOREIGN").ShouldBe(2);
    }

    [Fact]
    public async Task Foreign_privilege_on_a_managed_schema_is_reported_but_never_removed()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Schema, Schema, "intruders").Add(UcPrivileges.UseSchema);
        _client.Calls.Clear();

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Schema, Schema, "intruders", UcPrivileges.UseSchema).ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "FOREIGN").ShouldBe(1);
        _client.Calls.ShouldNotContain(c => c.StartsWith("patch:" + Schema + ":", StringComparison.Ordinal));
        Reverted.ShouldBe(0);
    }

    [Fact]
    public async Task Configured_principals_are_never_removed()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "prov-sp").Add("MANAGE");
        _client.Set(UcSecurableType.Table, Table, "query-sp").Add(UcPrivileges.Select);
        _client.Calls.Clear();

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "prov-sp", "MANAGE").ShouldBeTrue();
        _client.Holds(UcSecurableType.Table, Table, "query-sp", UcPrivileges.Select).ShouldBeTrue();
        _client.Calls.ShouldNotContain(c => c.StartsWith("patch:", StringComparison.Ordinal));
        Reverted.ShouldBe(0);
    }

    [Fact]
    public async Task Privilege_held_before_autheris_that_satisfies_a_consent_is_kept()
    {
        _client.Set(UcSecurableType.Table, Table, "analysts").Add(UcPrivileges.Select);
        await RunAsync();
        _client.Calls.Clear();

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "analysts", UcPrivileges.Select).ShouldBeTrue();
        _client.Calls.ShouldNotContain(c => c.StartsWith("patch:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Table_with_a_consent_that_cannot_be_provisioned_is_only_reported()
    {
        // A column-scoped consent is never provisioned; its grantee may hold a privilege Autheris cannot account for.
        _store.Consents.Add(Grant(Now, grantee: OtherOid, columns: ["id"]));
        _client.Principals[OtherOid] = Group("auditors", OtherOid);
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "auditors").Add(UcPrivileges.Select);

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "auditors", UcPrivileges.Select).ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "FOREIGN").ShouldBe(1);
        Reverted.ShouldBe(0);
    }

    [Fact]
    public async Task Table_with_a_consent_that_could_not_be_planned_is_only_reported()
    {
        await RunAsync();
        _store.Consents.Add(Grant(Now, grantee: OtherOid));
        _client.FailResolveFor.Add(OtherOid);
        _client.Set(UcSecurableType.Table, Table, "auditors").Add(UcPrivileges.Select);

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "auditors", UcPrivileges.Select).ShouldBeTrue();
        Reverted.ShouldBe(0);
    }

    [Fact]
    public async Task Table_matched_by_an_allow_pattern_consent_is_only_reported()
    {
        _context.PatternConsents.Add(new Consent
        {
            ObjectPattern = Source + ".SALES.ord*",
            DataSource = Source,
            Effect = ConsentEffect.Allow,
            TenantId = Tenant,
            GranteeType = GranteeType.Group,
            GranteeSid = new Autheris.Domain.Common.Sid(OtherOid),
            GrantKind = PermissionGrantKind.Data,
            ValidFrom = Now.AddDays(-1),
            ValidTo = Now.AddDays(30)
        });
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "auditors").Add(UcPrivileges.Select);

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "auditors", UcPrivileges.Select).ShouldBeTrue();
        Reverted.ShouldBe(0);
    }

    [Fact]
    public async Task Nothing_is_reverted_while_the_consent_set_changes()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        var reads = 0;
        _store.BeforeList = _ =>
        {
            // The second read of the cycle (the stability check before reverting) sees a consent committed meanwhile.
            if (++reads == 2)
            {
                _store.Consents.Add(Grant(Now, table: "returns", grantee: OtherOid));
            }
        };

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);

        _store.BeforeList = null;
        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeFalse();
        Reverted.ShouldBe(1);
    }

    [Fact]
    public async Task Failed_batch_falls_back_to_one_update_per_principal_and_audits_the_failure()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _client.Set(UcSecurableType.Table, Table, "ghosts").Add(UcPrivileges.Select);
        _client.FailPrincipal = "ghosts";

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeFalse();
        _client.Holds(UcSecurableType.Table, Table, "ghosts", UcPrivileges.Select).ShouldBeTrue();
        Reverted.ShouldBe(1);
        var failed = _store.Audit.Single(a => a.EventType == AuditEventTypes.GrantProvisioningFailed && a.Decision == "REVERT_FAILED");
        failed.DetailsJson.ShouldContain(UcErrorCodes.NotFound);
        failed.DetailsJson.ShouldNotContain("ghosts");
    }

    [Fact]
    public async Task Removal_not_confirmed_by_a_read_is_audited_as_failed_not_reverted()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _client.IgnoreUpdates = true;

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Reverted.ShouldBe(0);
        Audits(AuditEventTypes.GrantProvisioningFailed, "REVERT_FAILED").ShouldBe(1);
    }

    [Fact]
    public async Task Stale_lease_holder_removes_nothing()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _store.RejectFenced = audit => audit.Any(a => a.Decision == "REVERTING");
        _client.Calls.Clear();

        await Should.ThrowAsync<FencingTokenRejectedException>(RunAfterIntervalAsync);

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        _client.Calls.ShouldNotContain(c => c.Contains("intruders", StringComparison.Ordinal) && c.StartsWith("patch:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Unconfirmed_rename_is_never_reverted()
    {
        await RunAsync();
        _client.Principals[GroupOid] = Group("analysts-eu");
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _client.Calls.Clear();

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Reverted.ShouldBe(0);
    }

    [Fact]
    public async Task Configuration_that_breaks_the_preconditions_at_runtime_removes_nothing()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        var options = Options(drift: DatabricksDriftMode.Revert, queryClientId: "query-sp");
        options.DataSources.Connections["pat-source"] = new DataSourceConnectionOptions
        {
            Provider = "databricks",
            Databricks = new DatabricksDataSourceOptions
            {
                Host = DatabricksTestSupport.Host,
                WarehouseId = "wh-9",
                Auth = new DatabricksAuthOptions { Mode = DatabricksAuthMode.Pat, PatRef = "kv://pat" }
            }
        };
        _options.CurrentValue = options;

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Privilege_that_matches_an_accounted_one_up_to_case_is_kept()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "Analysts").Add(UcPrivileges.Select);

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "Analysts", UcPrivileges.Select).ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task On_behalf_of_query_source_at_runtime_removes_nothing()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        var options = Options(drift: DatabricksDriftMode.Revert, queryClientId: "query-sp");
        options.DataSources.Connections["obo-source"] = new DataSourceConnectionOptions
        {
            Provider = "databricks",
            Databricks = new DatabricksDataSourceOptions
            {
                Host = DatabricksTestSupport.Host,
                WarehouseId = "wh-8",
                Auth = new DatabricksAuthOptions { Mode = DatabricksAuthMode.OAuthObo, Obo = new DatabricksOboOptions { ClientId = "obo-app", ClientSecretRef = "kv://obo" } }
            }
        };
        _options.CurrentValue = options;

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Consent_of_another_tenant_on_the_table_blocks_the_revert()
    {
        _store.Consents.Add(Grant(Now, grantee: OtherOid, tenant: new Autheris.Domain.Common.TenantId("globex")));
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "partners").Add(UcPrivileges.Select);

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "partners", UcPrivileges.Select).ShouldBeTrue();
        Reverted.ShouldBe(0);
    }

    [Fact]
    public async Task Allow_pattern_consent_of_another_tenant_blocks_the_revert()
    {
        var pattern = new Consent
        {
            ObjectPattern = Source + ".sales.*",
            DataSource = Source,
            Effect = ConsentEffect.Allow,
            TenantId = new Autheris.Domain.Common.TenantId("globex"),
            GranteeType = GranteeType.Group,
            GranteeSid = new Autheris.Domain.Common.Sid(OtherOid),
            GrantKind = PermissionGrantKind.Data,
            ValidFrom = Now.AddDays(-1),
            ValidTo = Now.AddDays(30)
        };
        _store.Consents.Add(pattern);
        _context.PatternConsents.Add(pattern);
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "partners").Add(UcPrivileges.Select);

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "partners", UcPrivileges.Select).ShouldBeTrue();
        Reverted.ShouldBe(0);
    }

    [Fact]
    public async Task Broader_privilege_of_a_principal_with_a_wanted_privilege_is_kept()
    {
        _client.Set(UcSecurableType.Table, Table, "analysts").Add("ALL_PRIVILEGES");
        await RunAsync();

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "analysts", "ALL_PRIVILEGES").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Table_whose_wanted_privileges_are_not_all_in_place_is_only_reported()
    {
        await RunAsync();
        _store.Consents.Add(Grant(Now, grantee: OtherOid));
        _client.Principals[OtherOid] = Group("auditors", OtherOid);
        _client.FailPrincipal = "auditors";
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Failed_pattern_read_removes_nothing_and_ends_the_check_normally()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _context.FailPatternCallsFrom = _context.PatternCalls + 2;

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "FOREIGN").ShouldBe(1);
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Failed_consent_reads_remove_nothing_and_end_the_check_normally()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        var reads = 0;
        _store.BeforeList = _ =>
        {
            if (++reads == 2)
            {
                throw new InvalidOperationException("read failed");
            }
        };

        await RunAfterIntervalAsync();
        _store.BeforeList = null;
        _store.TenantListFailure = new InvalidOperationException("read failed");
        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Unparsable_allow_pattern_blocks_every_table()
    {
        _context.PatternConsents.Add(new Consent
        {
            ObjectPattern = "not a pattern",
            DataSource = Source,
            Effect = ConsentEffect.Allow,
            TenantId = Tenant,
            GranteeType = GranteeType.Group,
            GranteeSid = new Autheris.Domain.Common.Sid(OtherOid),
            GrantKind = PermissionGrantKind.Data,
            ValidFrom = Now.AddDays(-1),
            ValidTo = Now.AddDays(30)
        });
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Reverted.ShouldBe(0);
    }

    [Fact]
    public async Task Tenant_query_principal_is_never_removed()
    {
        _options.CurrentValue = Options(
            drift: DatabricksDriftMode.Revert,
            queryClientId: "query-sp",
            queryTenants: new Dictionary<string, DatabricksTenantPrincipalOptions> { ["acme"] = new() { ClientId = "tenant-sp", ClientSecretRef = "kv://t" } });
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "TENANT-SP").Add(UcPrivileges.Select);

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "TENANT-SP", UcPrivileges.Select).ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Ledger_privilege_of_another_or_orphaned_data_source_is_never_removed()
    {
        await RunAsync();
        var foreignRow = new UcLedgerEntry
        {
            DataSource = "former",
            SecurableType = UcSecurableType.Table,
            FullName = Table,
            Principal = "partners",
            PrincipalExternalId = OtherOid,
            Privilege = UcPrivileges.Select,
            State = UcLedgerState.Applied,
            CreatedAt = Now,
            UpdatedAt = Now
        };
        _store.Ledger[("former", foreignRow.Key)] = foreignRow;
        _client.Set(UcSecurableType.Table, Table, "partners").Add(UcPrivileges.Select);

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "partners", UcPrivileges.Select).ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Cancellation_after_the_update_still_audits_an_outcome()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _client.CancelAfterUpdate = true;

        await Should.ThrowAsync<OperationCanceledException>(RunAfterIntervalAsync);

        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(1);
        Audits(AuditEventTypes.GrantProvisioningFailed, "REVERT_UNKNOWN").ShouldBe(1);
    }

    [Fact]
    public async Task Dry_run_never_reverts()
    {
        await RunAsync();
        _options.CurrentValue = Options(DatabricksProvisioningMode.DryRun, DatabricksDriftMode.Revert, queryClientId: "query-sp");
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Failing_revert_backs_off_and_is_reported_overdue_once()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _client.IgnoreUpdates = true;

        for (var i = 0; i < 8; i++)
        {
            await RunAfterIntervalAsync();
        }

        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBeLessThan(8);
        Audits(AuditEventTypes.GrantProvisioningFailed, "REVERT_OVERDUE").ShouldBe(1);
    }

    [Fact]
    public async Task Foreign_principals_get_distinct_opaque_ids_in_the_audit()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _client.Set(UcSecurableType.Table, Table, "visitors").Add("MODIFY");

        await RunAfterIntervalAsync();

        var ids = _store.Audit.Where(a => a.Decision == "REVERTED")
            .Select(a => System.Text.Json.JsonDocument.Parse(a.DetailsJson).RootElement.GetProperty("PrincipalExternalId").GetString())
            .ToList();
        ids.Count.ShouldBe(2);
        ids.Distinct().Count().ShouldBe(2);
        _store.Audit.ShouldAllBe(a => !a.DetailsJson.Contains("intruders") && !a.DetailsJson.Contains("visitors"));
    }

    [Fact]
    public async Task Lost_lease_removes_nothing()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        await using var lease = new LostLease();
        _time.Advance(UcProvisioningReconciler.DriftCheckInterval + TimeSpan.FromSeconds(1));

        await new UcProvisioningReconciler(_options, _store, _client, _context, NullLogger<UcProvisioningReconciler>.Instance, _time, _state)
            .ExecuteAsync(new ClusterJobContext(1, lease), CancellationToken.None);

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    public async Task Consent_set_is_checked_again_before_each_table()
    {
        _store.Consents.Add(Grant(Now, table: "customers"));
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _client.Set(UcSecurableType.Table, "main.sales.customers", "intruders").Add("MODIFY");
        var reads = 0;
        _store.BeforeList = _ =>
        {
            // Plan, stability before the first table, stability before the second table.
            if (++reads == 3)
            {
                _store.Consents.Add(Grant(Now, table: "returns", grantee: OtherOid));
            }
        };

        await RunAfterIntervalAsync();

        Reverted.ShouldBe(1);
    }

    [Fact]
    public async Task Report_mode_never_removes()
    {
        _options.CurrentValue = Options(drift: DatabricksDriftMode.Report, queryClientId: "query-sp");
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");

        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeTrue();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Process_exit_after_update_is_completed_with_observed_outcome_on_next_drift_check()
    {
        await RunAsync();
        var intentRemoved = new UcRevertIntent(
            Guid.NewGuid(),
            Source,
            Tenant,
            Table,
            [new UcRevertPair("intruders", "MODIFY"), new UcRevertPair("still-there", "SELECT")],
            1,
            Now);
        await _store.SaveRevertIntentAsync(Source, 1, intentRemoved, [], CancellationToken.None);

        // Simulate state after a process exit: "intruders" was removed before exit, "still-there" remained.
        _client.Set(UcSecurableType.Table, Table, "still-there").Add("SELECT");
        // Even in Report mode, open REVERTING intents left by a previous process are still completed with their observed outcome.
        _options.CurrentValue = Options(drift: DatabricksDriftMode.Report, queryClientId: "query-sp");

        // Fresh UcProvisioningState simulates a brand-new process after restart.
        var restartedState = new UcProvisioningState();
        await new UcProvisioningReconciler(_options, _store, _client, _context, NullLogger<UcProvisioningReconciler>.Instance, _time, restartedState)
            .ExecuteAsync(new ClusterJobContext(2, null!), CancellationToken.None);

        _store.RevertIntents.ShouldBeEmpty();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTED").ShouldBe(1);
        var unknown = _store.Audit.Where(a => a.Decision == "REVERT_UNKNOWN").ToList();
        unknown.Count.ShouldBe(1);
        unknown[0].DetailsJson.ShouldContain("NOT_REMOVED");
        _store.Audit.ShouldAllBe(a => !a.DetailsJson.Contains("intruders") && !a.DetailsJson.Contains("still-there"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Failed_outcome_write_leaves_intent_open_and_next_drift_check_completes_it()
    {
        await RunAsync();
        _client.Set(UcSecurableType.Table, Table, "intruders").Add("MODIFY");
        _store.CompleteRevertIntentFailure = new InvalidOperationException("transient db failure");

        // ExecuteAsync isolates per-source persistence failures; the UC update succeeded while the outcome write failed.
        await RunAfterIntervalAsync();

        _client.Holds(UcSecurableType.Table, Table, "intruders", "MODIFY").ShouldBeFalse();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTING").ShouldBe(1);
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTED").ShouldBe(0);
        _store.RevertIntents.Count.ShouldBe(1);

        // Database recovers: next drift check observes the privilege is gone, audits REVERTED, and deletes the open intent.
        _store.CompleteRevertIntentFailure = null;
        await RunAfterIntervalAsync();

        _store.RevertIntents.ShouldBeEmpty();
        Audits(AuditEventTypes.GrantProvisioningDrift, "REVERTED").ShouldBe(1);
        _store.Audit.ShouldAllBe(a => !a.DetailsJson.Contains("intruders"));
    }

    private sealed class LostLease : Autheris.Application.State.IDistributedLease
    {
        private readonly CancellationTokenSource _lost = new();

        public LostLease() => _lost.Cancel();

        public string ResourceKey => "governance:uc-provisioning";

        public long Token => 1;

        public CancellationToken LeaseLost => _lost.Token;

        public DateTimeOffset LastConfirmedAt => DateTimeOffset.UnixEpoch;

        public ValueTask DisposeAsync()
        {
            _lost.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
