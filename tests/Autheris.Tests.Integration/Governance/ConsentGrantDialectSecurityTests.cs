using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance;
/// <summary>
/// ARCH-MNT-22 runtime security pins of the revoke path on PostgreSQL (the PostgreSQL and SQL Server variants run in the Integration contract
/// tests of CI, which need containers): the refactored statement-level core must keep authorisation, atomicity and the row-locked revoke by id.
/// </summary>
[Trait("Category", "Security")]
public sealed class ConsentGrantDialectSecurityTests : IDisposable
{
    private static readonly Sid Admin = new("S-1-5-21-ADMIN");

    private readonly PostgreSqlGovernanceRepository _repo = GovernanceTestDatabase.CreateRepository(new EpochValidationService());
    private readonly TableIdentifier _table = new("Sales", "Crm", "Orders_" + Guid.NewGuid().ToString("N")[..6]);
    private Guid _tableId;

    public void Dispose() => _repo.Dispose();

    private async Task EnsureTableAsync()
    {
        await using (var cmd = _repo.RawConnection().CreateCommand())
        {
            // The demo seed may already hold a GovernanceAdmin role under another id, so the membership resolves the role by name.
            cmd.CommandText = @"SELECT 1;";
            cmd.Parameters.AddWithValue("@id", Guid.NewGuid().ToString());
            cmd.Parameters.AddWithValue("@sid", Admin.Value);
            await cmd.ExecuteNonQueryAsync();
        }

        var table = new Table
        {
            Id = Guid.NewGuid(), SourceName = _table.Domain, SchemaName = _table.Schema, TableName = _table.TableName,
            IsActive = true
        };
        _tableId = (await _repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = _table, Table = table, Columns = [new TableColumn { TableId = table.Id, ColumnName = "id", DataType = "INT" }]
        })).Table.Id;
    }

    private Consent UserConsent(string sid) => new()
    {
        TableId = _tableId, TableIdentifier = _table, GranteeType = GranteeType.User, GranteeSid = new Sid(sid), Effect = ConsentEffect.Allow,
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(30), CreatedBySid = Admin
    };

    [Trait("Category", "Security")]
    [Fact]
    public async Task Revoke_Unauthorized_NonGrantee_Throws_And_Writes_No_Change()
    {
        // ARCH-MNT-22-T-04 (PostgreSQL).
        await EnsureTableAsync();
        var consent = await _repo.CreateConsentAsync(UserConsent("S-1-5-21-Alice"));
        var epochBefore = await _repo.GetTableEpochAsync(_table);
        var auditBefore = (await _repo.GetAuditLogEntriesAsync(100)).Count(e => e.EventType == "CONSENT_REVOKED");

        var mallory = Autheris.Domain.Security.ConsentRevocationAuthority.FromPrincipal(new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity(
            [
                new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, "S-1-5-21-MALLORY")            ], "test")));
        await Should.ThrowAsync<Autheris.Domain.Exceptions.ConsentRevocationForbiddenException>(() => _repo.RevokeConsentAsync(consent.Id, new Sid("S-1-5-21-MALLORY"), "nope", mallory));
        await Should.ThrowAsync<Autheris.Domain.Exceptions.ConsentRevocationForbiddenException>(() => _repo.ReplaceConsentsAsync([consent.Id], [], new Sid("S-1-5-21-MALLORY"), "nope", mallory));

        (await _repo.GetConsentByIdAsync(consent.Id))!.IsRevoked.ShouldBeFalse();
        (await _repo.GetTableEpochAsync(_table)).ShouldBe(epochBefore);
        (await _repo.GetAuditLogEntriesAsync(100)).Count(e => e.EventType == "CONSENT_REVOKED").ShouldBe(auditBefore);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Revoke_ById_RevokesOnlyTheAddressedConsent()
    {
        // ARCH-MNT-22-T-05 (PostgreSQL): the revoke-by-id exemption (SC-04 a) touches exactly the addressed (locked) row; a sibling consent of the
        // same grantee on the same table stays active, and the revocation is audited.
        await EnsureTableAsync();
        var mine = await _repo.CreateConsentAsync(UserConsent("S-1-5-21-Alice"));
        var sibling = await _repo.CreateConsentAsync(UserConsent("S-1-5-21-Alice"));
        var governanceAdmin = Autheris.Domain.Security.ConsentRevocationAuthority.FromPrincipal(new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity(
            [
                new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, Admin.Value),
                new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Role, "GovernanceAdmin")            ], "test")));

        await _repo.ReplaceConsentsAsync([mine.Id], [], Admin, "revoke the addressed consent only", governanceAdmin);

        (await _repo.GetConsentByIdAsync(mine.Id))!.IsRevoked.ShouldBeTrue();
        (await _repo.GetConsentByIdAsync(sibling.Id))!.IsRevoked.ShouldBeFalse();
        (await _repo.GetActiveConsentsForSubjectsAsync([new Sid("S-1-5-21-Alice")], _table, DateTimeOffset.UtcNow)).Select(c => c.Id).ShouldBe([sibling.Id]);
        (await _repo.GetAuditLogEntriesAsync(100)).ShouldContain(e => e.EventType == "CONSENT_REVOKED");
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task Revoke_GranteeSelf_IsAllowedWithoutApproverRights_AndAuditsTheDecisionLiteral()
    {
        // The audit decision literal is "REVOKED" in every dialect (DEF-03).
        await EnsureTableAsync();
        var consent = await _repo.CreateConsentAsync(UserConsent("S-1-5-21-Alice"));

        var aliceAuth = Autheris.Domain.Security.ConsentRevocationAuthority.FromPrincipal(new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity(
            [
                new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, "S-1-5-21-Alice")            ], "test")));
        await _repo.RevokeConsentAsync(consent.Id, new Sid("S-1-5-21-Alice"), "self", aliceAuth);

        (await _repo.GetConsentByIdAsync(consent.Id))!.IsRevoked.ShouldBeTrue();
        (await _repo.GetAuditLogEntriesAsync(100)).ShouldContain(e => e.EventType == "CONSENT_REVOKED" && e.Decision == "REVOKED");
    }
}
