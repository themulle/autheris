using System;
using System.Data.Common;
using System.Threading.Tasks;
using Autheris.Application.Governance.Retention;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for the terminal consent and consent request purge of <c>IGovernanceRetentionStore</c> across PostgreSQL and SQL Server
/// (issue #1814). Only consents and requests past the cutoff in a terminal state and no longer referenced are deleted; their children cascade,
/// the grant ledger and the consent event feed keep every row, and no row of another tenant is touched. The purge has no paging and no soft
/// delete: a batch deletes at most its size, a deleted row is gone.
/// </summary>
public abstract class ConsentRetentionContract : GovernanceContractBase
{
    private static readonly DateTimeOffset Cutoff = new(2024, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset LongAgo = Cutoff.AddDays(-30);
    private static readonly DateTimeOffset Recent = Cutoff.AddDays(5);
    private static readonly DateTimeOffset Future = new(2999, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private IGovernanceRetentionStore Retention => Store.Services.GetRequiredService<IGovernanceRetentionStore>();

    private long _seq;

    private async Task<int> PurgeAllAsync(int batch = 100)
    {
        var total = 0;
        int deleted;
        do
        {
            deleted = await Retention.PurgeTerminalConsentsAsync(Cutoff, batch);
            total += deleted;
        }
        while (deleted == batch);

        do
        {
            deleted = await Retention.PurgeTerminalConsentRequestsAsync(Cutoff, batch);
            total += deleted;
        }
        while (deleted == batch);

        return total;
    }

    private async Task<string> ConsentAsync(
        string tenant,
        DateTimeOffset validTo,
        bool revoked = false,
        DateTimeOffset? revokedAt = null,
        string? requestId = null,
        bool pattern = false)
    {
        var id = Guid.NewGuid().ToString();
        string? tableId = pattern ? null : (await Store.SeedCatalogTableAsync()).ToString();
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO CONSENTS (id, table_id, consent_request_id, effect, grantee_type, grantee_sid, valid_from, valid_to, is_revoked, revoked_at, tenant_id, object_pattern, data_source) " +
            "VALUES (@id, @table, @request, 'ALLOW', 'USER', 'S-1-5-21-1814', @from, @to, @revoked, @revokedAt, @tenant, @pattern, @source)",
            ("@id", id), ("@table", tableId), ("@request", requestId), ("@from", LongAgo.AddDays(-100)), ("@to", validTo),
            ("@revoked", revoked ? 1 : 0), ("@revokedAt", revokedAt), ("@tenant", tenant),
            ("@pattern", pattern ? "sales.*" : null), ("@source", pattern ? "contract" : null));
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO CONSENT_COLUMN_RULES (id, consent_id, table_column_id, column_name, access_level) VALUES (@id, @consent, @col, 'amount', 1)",
            ("@id", Guid.NewGuid().ToString()), ("@consent", id), ("@col", Guid.NewGuid().ToString()));
        return id;
    }

    private async Task GrantRecordAsync(string tenant, string consentId, string recordType)
    {
        var seq = ++_seq;
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO GRANT_RECORDS (tenant_id, seq, id, record_type, consent_id, grant_source, grantee_type, grantee_ref, object_id, scope_json, " +
            "requested_by, decision_json, decided_at, recorded_at, prev_hash, record_hash, signature, key_id) " +
            "VALUES (@tenant, @seq, @id, @type, @consent, 'CONSENT_REQUEST', 'USER', 'S-1-5-21-1814', 'contract.dbo.t', '{}', 'system', '{}', @at, @at, @hash, @hash, 'sig', 'k1')",
            ("@tenant", tenant), ("@seq", seq), ("@id", Guid.NewGuid().ToString()), ("@type", recordType), ("@consent", consentId),
            ("@at", LongAgo), ("@hash", new string('0', 64)));
    }

    private async Task ConsentEventAsync(string tenant, string consentId)
    {
        var seq = ++_seq;
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO CONSENT_EVENTS (tenant_id, seq, id, type, subject_id, payload_json, created_at) VALUES (@tenant, @seq, @id, 'grant.revoked', @subject, '{}', @at)",
            ("@tenant", tenant), ("@seq", seq), ("@id", Guid.NewGuid().ToString()), ("@subject", consentId), ("@at", LongAgo));
    }

    private async Task ProvisioningAsync(string tenant, string consentId, string state) =>
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO UC_GRANT_PROVISIONING (tenant_id, consent_id, data_source, state, updated_at) VALUES (@tenant, @consent, 'uc', @state, @at)",
            ("@tenant", tenant), ("@consent", consentId), ("@state", state), ("@at", LongAgo));

    private async Task<string> RequestAsync(string tenant, string status, DateTimeOffset updatedAt, string? bundle = null)
    {
        var id = Guid.NewGuid().ToString();
        var tableId = (await Store.SeedCatalogTableAsync()).ToString();
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO CONSENT_REQUESTS (id, table_id, requester_sid, requested_grantee_type, requested_grantee_ref, business_justification, status, " +
            "requested_at, requested_valid_to, tenant_id, requested_valid_from, updated_at, bundle_id) " +
            "VALUES (@id, @table, 'S-1-5-21-1814', 'USER', 'S-1-5-21-1814', 'contract', @status, @at, @at, @tenant, @at, @updated, @bundle)",
            ("@id", id), ("@table", tableId), ("@status", status), ("@at", LongAgo.AddDays(-100)), ("@tenant", tenant),
            ("@updated", updatedAt), ("@bundle", bundle));
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO APPROVAL_STEPS (id, consent_request_id, step_number, approver_sid, decision) VALUES (@id, @request, 1, 'S-1-5-21-OWNER', @decision)",
            ("@id", Guid.NewGuid().ToString()), ("@request", id), ("@decision", status == "REJECTED" ? "REJECTED" : "APPROVED")); // a stored step is a decision (APPROVED or REJECTED)
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO PROFILE_ASSIGNMENT_ITEMS (tenant_id, request_id, item_no, object_ref, owner_sid, owner_decision) VALUES (@tenant, @request, 1, 'contract.dbo.t', 'S-1-5-21-OWNER', 'APPROVED')",
            ("@tenant", tenant), ("@request", id));
        return id;
    }

    private async Task<int> CountAsync(string sql, params (string Name, object? Value)[] parameters) =>
        await Store.ExecuteScalarAsync(sql, parameters) switch
        {
            long l => (int)l,
            int i => i,
            var other => throw new InvalidOperationException("Unexpected COUNT result " + other)
        };

    private async Task<bool> ConsentExistsAsync(string id) =>
        await CountAsync("SELECT COUNT(*) FROM CONSENTS WHERE id = @id", ("@id", id)) == 1;

    private async Task<bool> RequestExistsAsync(string id) =>
        await CountAsync("SELECT COUNT(*) FROM CONSENT_REQUESTS WHERE id = @id", ("@id", id)) == 1;

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Purge_deletes_only_terminal_consents_past_the_horizon()
    {
        if (!Store.IsAvailable) return;

        var tenant = Store.TenantA.Value;
        var revokedOld = await ConsentAsync(tenant, Future, revoked: true, revokedAt: LongAgo);
        var revokedRecent = await ConsentAsync(tenant, Future, revoked: true, revokedAt: Recent);
        var expiredRecorded = await ConsentAsync(tenant, LongAgo);
        await GrantRecordAsync(tenant, expiredRecorded, "EXPIRED");
        var expiredUnrecorded = await ConsentAsync(tenant, LongAgo);
        var expiredPattern = await ConsentAsync(tenant, LongAgo, pattern: true);
        var expiredRecent = await ConsentAsync(tenant, Recent);
        var active = await ConsentAsync(tenant, Future);
        var provisioned = await ConsentAsync(tenant, Future, revoked: true, revokedAt: LongAgo);
        await ProvisioningAsync(tenant, provisioned, "PROVISIONED");
        var deprovisioned = await ConsentAsync(tenant, Future, revoked: true, revokedAt: LongAgo);
        await ProvisioningAsync(tenant, deprovisioned, "REVOKED");

        (await PurgeAllAsync()).ShouldBe(4);

        (await ConsentExistsAsync(revokedOld)).ShouldBeFalse();
        (await ConsentExistsAsync(expiredRecorded)).ShouldBeFalse();
        (await ConsentExistsAsync(expiredPattern)).ShouldBeFalse("a pattern grant has no expiry record");
        (await ConsentExistsAsync(deprovisioned)).ShouldBeFalse();
        (await ConsentExistsAsync(revokedRecent)).ShouldBeTrue("revoked after the cutoff");
        (await ConsentExistsAsync(expiredUnrecorded)).ShouldBeTrue("the expiry sweep has not recorded the expiry yet");
        (await ConsentExistsAsync(expiredRecent)).ShouldBeTrue("expired after the cutoff");
        (await ConsentExistsAsync(active)).ShouldBeTrue();
        (await ConsentExistsAsync(provisioned)).ShouldBeTrue("Unity Catalog privileges are not confirmed revoked");

        // Children cascade; the REVOKED provisioning feedback leaves with its consent, the open one stays.
        (await CountAsync("SELECT COUNT(*) FROM CONSENT_COLUMN_RULES WHERE consent_id = @id", ("@id", revokedOld))).ShouldBe(0);
        (await CountAsync("SELECT COUNT(*) FROM CONSENT_COLUMN_RULES WHERE consent_id = @id", ("@id", active))).ShouldBe(1);
        (await CountAsync("SELECT COUNT(*) FROM UC_GRANT_PROVISIONING WHERE consent_id = @id", ("@id", deprovisioned))).ShouldBe(0);
        (await CountAsync("SELECT COUNT(*) FROM UC_GRANT_PROVISIONING WHERE consent_id = @id", ("@id", provisioned))).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Purge_keeps_grant_records_and_consent_events()
    {
        if (!Store.IsAvailable) return;

        var tenant = Store.TenantA.Value;
        var revoked = await ConsentAsync(tenant, Future, revoked: true, revokedAt: LongAgo);
        await GrantRecordAsync(tenant, revoked, "ISSUED");
        await GrantRecordAsync(tenant, revoked, "REVOKED");
        await ConsentEventAsync(tenant, revoked);

        (await PurgeAllAsync()).ShouldBe(1);

        (await ConsentExistsAsync(revoked)).ShouldBeFalse();
        (await CountAsync("SELECT COUNT(*) FROM GRANT_RECORDS WHERE consent_id = @id", ("@id", revoked))).ShouldBe(2);
        (await CountAsync("SELECT COUNT(*) FROM CONSENT_EVENTS WHERE subject_id = @id", ("@id", revoked))).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Purge_keeps_requests_that_are_still_referenced()
    {
        if (!Store.IsAvailable) return;

        var tenant = Store.TenantA.Value;
        var rejected = await RequestAsync(tenant, "REJECTED", LongAgo);
        var pending = await RequestAsync(tenant, "PENDING", LongAgo);
        // An unknown status never reaches the purge: the CHECK constraint of CONSENT_REQUESTS.status rejects it.
        await Should.ThrowAsync<DbException>(() => RequestAsync(tenant, "SOMETHING_NEW", LongAgo));
        var recent = await RequestAsync(tenant, "WITHDRAWN", Recent);
        var approvedActive = await RequestAsync(tenant, "APPROVED", LongAgo);
        await ConsentAsync(tenant, Future, requestId: approvedActive);
        var approvedDone = await RequestAsync(tenant, "APPROVED", LongAgo);
        await ConsentAsync(tenant, Future, revoked: true, revokedAt: LongAgo, requestId: approvedDone);
        var visibility = await RequestAsync(tenant, "APPROVED", LongAgo);
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO CATALOG_VISIBILITY_GRANTS (id, tenant_id, container_kind, container_id, grantee_type, grantee_sid, grantee_sid_norm, valid_from, " +
            "granted_by_sid, approver_capacity, request_id, created_at) VALUES (@id, @tenant, 'DOMAIN', @container, 'USER', 'S-1', 'S-1', @at, 'S-2', 'DATA_OWNER', @request, @at)",
            ("@id", Guid.NewGuid().ToString()), ("@tenant", tenant), ("@container", Guid.NewGuid().ToString()), ("@at", LongAgo), ("@request", visibility));
        var bundle = Guid.NewGuid().ToString();
        var bundled = await RequestAsync(tenant, "REJECTED", LongAgo, bundle);
        var openSibling = await RequestAsync(tenant, "PENDING", LongAgo, bundle);

        await PurgeAllAsync();

        (await RequestExistsAsync(rejected)).ShouldBeFalse();
        (await RequestExistsAsync(approvedDone)).ShouldBeFalse("its only consent left in the same cycle");
        (await RequestExistsAsync(pending)).ShouldBeTrue();
        (await RequestExistsAsync(recent)).ShouldBeTrue();
        (await RequestExistsAsync(approvedActive)).ShouldBeTrue("an active consent references it");
        (await RequestExistsAsync(visibility)).ShouldBeTrue("a catalog visibility grant references it");
        (await RequestExistsAsync(bundled)).ShouldBeTrue("its bundle still has an open request");
        (await RequestExistsAsync(openSibling)).ShouldBeTrue();

        // Children of a purged request go with it.
        (await CountAsync("SELECT COUNT(*) FROM APPROVAL_STEPS WHERE consent_request_id = @id", ("@id", rejected))).ShouldBe(0);
        (await CountAsync("SELECT COUNT(*) FROM PROFILE_ASSIGNMENT_ITEMS WHERE request_id = @id", ("@id", rejected))).ShouldBe(0);
        (await CountAsync("SELECT COUNT(*) FROM APPROVAL_STEPS WHERE consent_request_id = @id", ("@id", pending))).ShouldBe(1);
        (await CountAsync("SELECT COUNT(*) FROM PROFILE_ASSIGNMENT_ITEMS WHERE request_id = @id", ("@id", pending))).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Purge_has_no_cross_tenant_effect()
    {
        if (!Store.IsAvailable) return;

        var a = Store.TenantA.Value;
        var b = Store.TenantB.Value;
        var revokedA = await ConsentAsync(a, Future, revoked: true, revokedAt: LongAgo);
        await ProvisioningAsync(a, revokedA, "REVOKED");
        var activeB = await ConsentAsync(b, Future);

        // Tenant B holds provisioning feedback and profile items under tenant A's ids: they are not A's children.
        await ProvisioningAsync(b, revokedA, "REVOKED");
        var rejectedA = await RequestAsync(a, "REJECTED", LongAgo);
        await Store.ExecuteNonQueryAsync(
            "INSERT INTO PROFILE_ASSIGNMENT_ITEMS (tenant_id, request_id, item_no, object_ref, owner_sid, owner_decision) VALUES (@tenant, @request, 1, 'x', 'S-1', 'APPROVED')",
            ("@tenant", b), ("@request", rejectedA));

        (await PurgeAllAsync()).ShouldBe(2);

        (await ConsentExistsAsync(revokedA)).ShouldBeFalse();
        (await RequestExistsAsync(rejectedA)).ShouldBeFalse();
        (await ConsentExistsAsync(activeB)).ShouldBeTrue();
        (await CountAsync("SELECT COUNT(*) FROM UC_GRANT_PROVISIONING WHERE tenant_id = @t", ("@t", b))).ShouldBe(1);
        (await CountAsync("SELECT COUNT(*) FROM UC_GRANT_PROVISIONING WHERE tenant_id = @t", ("@t", a))).ShouldBe(0);
        (await CountAsync("SELECT COUNT(*) FROM PROFILE_ASSIGNMENT_ITEMS WHERE tenant_id = @t", ("@t", b))).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Reads_never_return_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        // The purge reads candidates of all tenants but matches every child by tenant and id.
        var revokedB = await ConsentAsync(Store.TenantB.Value, Future, revoked: true, revokedAt: LongAgo);
        var activeA = await ConsentAsync(Store.TenantA.Value, Future);

        (await Retention.PurgeTerminalConsentsAsync(Cutoff, 10)).ShouldBe(1);

        (await ConsentExistsAsync(revokedB)).ShouldBeFalse();
        (await ConsentExistsAsync(activeA)).ShouldBeTrue();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Writes_cannot_modify_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        var revokedA = await ConsentAsync(Store.TenantA.Value, Future, revoked: true, revokedAt: LongAgo);
        await ProvisioningAsync(Store.TenantB.Value, revokedA, "PROVISIONED");

        // Another tenant's open provisioning row under the same consent id does not belong to tenant A's consent.
        (await Retention.PurgeTerminalConsentsAsync(Cutoff, 10)).ShouldBe(1);
        (await CountAsync("SELECT COUNT(*) FROM UC_GRANT_PROVISIONING WHERE consent_id = @id", ("@id", revokedA))).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Missing_or_unparseable_tenant_id_throws()
    {
        if (!Store.IsAvailable) return;

        // The purge takes no tenant; an invalid batch size is rejected before any statement runs.
        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => Retention.PurgeTerminalConsentsAsync(Cutoff, 0));
        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => Retention.PurgeTerminalConsentRequestsAsync(Cutoff, 0));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var revoked = await ConsentAsync(Store.TenantA.Value, Future, revoked: true, revokedAt: LongAgo);
        var rejected = await RequestAsync(Store.TenantA.Value, "REJECTED", LongAgo);

        (await PurgeAllAsync()).ShouldBe(2);
        (await PurgeAllAsync()).ShouldBe(0, "a second purge finds nothing");
        (await ConsentExistsAsync(revoked)).ShouldBeFalse();
        (await RequestExistsAsync(rejected)).ShouldBeFalse();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        // The purge never writes a row that could conflict, and the ledger row of a purged consent stays.
        var revoked = await ConsentAsync(Store.TenantA.Value, Future, revoked: true, revokedAt: LongAgo);
        await GrantRecordAsync(Store.TenantA.Value, revoked, "REVOKED");
        (await Retention.PurgeTerminalConsentsAsync(Cutoff, 10)).ShouldBe(1);
        (await CountAsync("SELECT COUNT(*) FROM GRANT_RECORDS WHERE consent_id = @id", ("@id", revoked))).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;

        // Oldest first: a batch of one takes the consent that expired first.
        var older = await ConsentAsync(Store.TenantA.Value, LongAgo.AddDays(-10), pattern: true);
        var newer = await ConsentAsync(Store.TenantA.Value, LongAgo, pattern: true);

        (await Retention.PurgeTerminalConsentsAsync(Cutoff, 1)).ShouldBe(1);
        (await ConsentExistsAsync(older)).ShouldBeFalse();
        (await ConsentExistsAsync(newer)).ShouldBeTrue();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;

        for (var i = 0; i < 5; i++)
        {
            await ConsentAsync(Store.TenantA.Value, Future, revoked: true, revokedAt: LongAgo);
        }

        (await Retention.PurgeTerminalConsentsAsync(Cutoff, 2)).ShouldBe(2);
        (await Retention.PurgeTerminalConsentsAsync(Cutoff, 10_000)).ShouldBe(3);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;

        // No soft delete: a purged consent is gone, its children with it.
        var revoked = await ConsentAsync(Store.TenantA.Value, Future, revoked: true, revokedAt: LongAgo);
        (await PurgeAllAsync()).ShouldBe(1);
        (await CountAsync("SELECT COUNT(*) FROM CONSENT_COLUMN_RULES WHERE consent_id = @id", ("@id", revoked))).ShouldBe(0);
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlConsentRetentionContractTests(GovernancePostgresFixture fixture) : ConsentRetentionContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() => GovernanceTestStore.CreatePostgreSqlAsync(fixture, "consent_retention_contract");
}

[Collection(GovernanceSqlServerCollection.Name)]
public sealed class SqlServerConsentRetentionContractTests(GovernanceSqlServerFixture fixture) : ConsentRetentionContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() => GovernanceTestStore.CreateSqlServerAsync(fixture, "consent_retention_contract");
}
