using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Grants;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using FluentAssertions;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Expiry sweep store contract (issue #1838): keyset paging of the reminder and timeout candidates, due-only request selection,
/// and the locked state re-check before an expiry is recorded. Both engines must behave identically.
/// </summary>
public abstract partial class ConsentWorkflowEventsContract
{
    // Far-future window that no other test writes into, so the cross-tenant sweep queries see only this test's rows.
    private static readonly DateTimeOffset SweepNow = new(2090, 1, 1, 12, 0, 0, TimeSpan.Zero);

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Reminder_candidates_page_by_expiry_and_id_without_gaps_or_repeats()
    {
        if (!Store.IsAvailable) return;

        var (table, tableId) = await SeedSweepTableAsync("reminder_paging_");
        var expected = new List<Consent>();
        foreach (var days in new[] { 4, 2, 1, 2, 3 })
        {
            expected.Add(await Store.Consents.CreateConsentAsync(new Consent
            {
                TableId = tableId, TableIdentifier = table, TenantId = days % 2 == 0 ? Store.TenantA : Store.TenantB,
                GranteeType = GranteeType.User, GranteeSid = new Sid("S-1-5-21-SWEEP-" + days), Effect = ConsentEffect.Allow,
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = SweepNow.AddDays(days)
            }));
        }

        var seen = new List<ExpiringGrantCandidate>();
        GrantExpirySweepCursor? cursor = null;
        for (var page = 0; page < 10; page++)
        {
            var rows = await Store.GrantExpiry.GetGrantsWithPendingReminderAsync(SweepNow, SweepNow.AddDays(365), 10, cursor, limit: 2);
            rows.Count.Should().BeLessOrEqualTo(2);
            seen.AddRange(rows);
            if (rows.Count < 2) break;
            cursor = new GrantExpirySweepCursor(rows[^1].Consent.ValidTo, rows[^1].Consent.Id.ToString("D"));
        }

        var mine = seen.Where(c => expected.Any(e => e.Id == c.Consent.Id)).ToList();
        mine.Should().HaveCount(expected.Count, "every row is returned exactly once across the pages");
        mine.Select(c => c.Consent.Id).Distinct().Should().HaveCount(expected.Count);
        mine.Select(c => c.Consent.ValidTo).Should().BeInAscendingOrder();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Pending_request_candidates_are_due_only_and_page_without_gaps()
    {
        if (!Store.IsAvailable) return;

        var (table, tableId) = await SeedSweepTableAsync("timeout_paging_");
        var oldBase = new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var due = new List<Guid>();
        foreach (var minutes in new[] { 3, 0, 1, 1, 2 })
        {
            due.Add(await CreateSweepRequestAsync(table, tableId, minutes % 2 == 0 ? Store.TenantA : Store.TenantB, oldBase.AddMinutes(minutes)));
        }

        var notDue = await CreateSweepRequestAsync(table, tableId, Store.TenantA, oldBase.AddDays(2));

        var seen = new List<ConsentRequest>();
        GrantExpirySweepCursor? cursor = null;
        for (var page = 0; page < 10; page++)
        {
            var rows = await Store.GrantExpiry.GetOpenPendingRequestsAsync(oldBase.AddDays(1), cursor, limit: 2);
            rows.Count.Should().BeLessOrEqualTo(2);
            seen.AddRange(rows);
            if (rows.Count < 2) break;
            cursor = new GrantExpirySweepCursor(rows[^1].RequestedAt, rows[^1].Id.ToString("D"));
        }

        seen.Should().OnlyContain(r => r.RequestedAt <= oldBase.AddDays(1));
        seen.Select(r => r.Id).Should().NotContain(notDue);
        var mine = seen.Where(r => due.Contains(r.Id)).ToList();
        mine.Should().HaveCount(due.Count, "every due request is returned exactly once across the pages");
        mine.Select(r => r.Id).Distinct().Should().HaveCount(due.Count);
        mine.Select(r => r.RequestedAt).Should().BeInAscendingOrder();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Expiry_after_revoke_records_nothing()
    {
        if (!Store.IsAvailable) return;

        var (table, tableId) = await SeedSweepTableAsync("expiry_revoke_");
        var grantee = new Sid("S-1-5-21-SWEEP-REVOKE");
        var revoked = await CreateGrantAsync(grantee, table, tableId, requestId: null);
        var active = await CreateGrantAsync(grantee, table, tableId, requestId: null);
        var expiredAt = active.ValidTo.AddDays(1);

        Store.SetCaller(new CallerContext("contract-test", "1.0", "revoke"));
        var authority = ConsentRevocationAuthority.FromPrincipal(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, grantee.Value), new Claim("tenant_id", Store.TenantA.Value)], "test")));
        await Store.Consents.RevokeConsentAsync(revoked.Id, grantee, "revoked before the sweep recorded the expiry", authority);

        // The candidate was listed before the revoke: recording it now must write nothing.
        (await Store.GrantExpiry.RecordGrantExpiryAsync(new ExpiringGrantCandidate(revoked, ConsentWorkflowMode.Internal, null), expiredAt))
            .Should().BeFalse();

        // A grant that is not past valid_to yet (for example renewed since it was listed) is not recorded either.
        (await Store.GrantExpiry.RecordGrantExpiryAsync(new ExpiringGrantCandidate(active, ConsentWorkflowMode.Internal, null), active.ValidTo.AddMinutes(-1)))
            .Should().BeFalse();

        // An active expired grant is recorded exactly once.
        (await Store.GrantExpiry.RecordGrantExpiryAsync(new ExpiringGrantCandidate(active, ConsentWorkflowMode.Internal, null), expiredAt))
            .Should().BeTrue();
        (await Store.GrantExpiry.RecordGrantExpiryAsync(new ExpiringGrantCandidate(active, ConsentWorkflowMode.Internal, null), expiredAt))
            .Should().BeFalse();

        var feed = await Store.ConsentEventOutbox.ReadFeedAsync(Store.TenantA, 0, 500);
        feed.Events.Should().NotContain(e => e.Type == ConsentEventTypes.GrantExpired && e.SubjectId == revoked.Id.ToString("D"));
        feed.Events.Where(e => e.Type == ConsentEventTypes.GrantExpired && e.SubjectId == active.Id.ToString("D")).Should().ContainSingle();
    }

    private async Task<(TableIdentifier Table, Guid TableId)> SeedSweepTableAsync(string prefix)
    {
        var table = new TableIdentifier("sales", "dbo", prefix + Guid.NewGuid().ToString("N")[..8]);
        var meta = await Store.Repository.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = table,
            OwnerTenantId = Store.TenantA.Value,
            Table = new Table { Id = Guid.NewGuid(), SourceName = table.Domain, SchemaName = table.Schema, TableName = table.TableName, IsActive = true }
        });
        return (table, meta.Table.Id);
    }

    private async Task<Guid> CreateSweepRequestAsync(TableIdentifier table, Guid tableId, TenantId tenant, DateTimeOffset requestedAt)
    {
        var request = await Store.Repository.CreateConsentRequestAsync(new ConsentRequest
        {
            TableId = tableId,
            TableIdentifier = table,
            RequesterSid = new Sid("S-1-5-21-SWEEP-REQ"),
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = "S-1-5-21-SWEEP-REQ",
            BusinessJustification = "Expiry sweep paging contract test request.",
            RequestedAt = requestedAt,
            RequestedValidTo = requestedAt.AddDays(14),
            Status = "PENDING",
            WorkflowMode = ConsentWorkflowMode.Internal,
            TenantId = tenant
        });
        return request.Id;
    }
}
