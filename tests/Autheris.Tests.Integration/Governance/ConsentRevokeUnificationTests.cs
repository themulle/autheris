using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance;
/// <summary>
/// DEF-02/03/04 (PostgreSQL runtime; the PostgreSQL and SQL Server variants are in the Integration project): one revoke behaviour for all entry
/// points: one decision literal, approver check inside the transaction, no-op on an already revoked grant.
/// </summary>
public sealed class ConsentRevokeUnificationTests : IDisposable
{
    private static readonly Sid Grantee = new("S-1-5-21-Alice");
    private static readonly Sid Admin = new("S-1-5-21-ADMIN");
    private static readonly Guid SyncMarker = Guid.Parse("00000000-0000-0000-0000-0000000000a1");

    private readonly PostgreSqlGovernanceRepository _repo = GovernanceTestDatabase.CreateRepository(new EpochValidationService());
    private readonly TableIdentifier _table = new("Sales", "Crm", "Orders_" + Guid.NewGuid().ToString("N")[..6]);
    private Guid _tableId;

    public void Dispose() => _repo.Dispose();

    private async Task EnsureTableAsync()
    {
        await ExecAsync("SELECT 1;");
        var table = new Table
        {
            Id = Guid.NewGuid(), SourceName = _table.Domain, SchemaName = _table.Schema, TableName = _table.TableName,
            Description = "before",
            IsActive = true
        };
        _tableId = (await _repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = _table, Table = table, Columns = [new TableColumn { TableId = table.Id, ColumnName = "id", DataType = "INT" }]
        })).Table.Id;
    }

    private async Task ExecAsync(string sql, params (string Name, object Value)[] parameters)
    {
        await using var cmd = _repo.RawConnection().CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            cmd.Parameters.AddWithValue(name, value);
        }

        await cmd.ExecuteNonQueryAsync();
    }

    private async Task<Consent> CreateConsentAsync(string grantee = "S-1-5-21-Alice") =>
        await _repo.CreateConsentAsync(new Consent
        {
            TableId = _tableId, TableIdentifier = _table, GranteeType = GranteeType.User, GranteeSid = new Sid(grantee), Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(30), CreatedBySid = Admin
        });

    private async Task MarkSystemConsentAsync(Guid consentId)
    {
        await ExecAsync("SET session_replication_role = replica;");
        await ExecAsync("UPDATE CONSENTS SET consent_request_id = @r WHERE id = @id", ("@r", SyncMarker.ToString()), ("@id", consentId.ToString()));
    }

    private async Task<bool> IsRevokedAsync(Guid consentId)
    {
        await using var cmd = _repo.RawConnection().CreateCommand();
        cmd.CommandText = "SELECT is_revoked FROM CONSENTS WHERE id = @id";
        cmd.Parameters.AddWithValue("@id", consentId.ToString());
        return Convert.ToInt32(await cmd.ExecuteScalarAsync()) == 1;
    }

    private async Task<List<AuditLogEntry>> AuditAsync(string eventType) =>
        (await _repo.GetAuditLogEntriesAsync(500)).Where(e => e.EventType == eventType).ToList();

    private static Autheris.Domain.Security.ConsentRevocationAuthority TokenAuthority(Sid actor) =>
        Autheris.Domain.Security.ConsentRevocationAuthority.FromPrincipal(new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity(
            [
                new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, actor.Value)
            ], "test")));

    /// <summary>
    /// <see cref="Admin"/> stands for a container owner whose revocation the grant revoke authority verified (#1009: the store has no
    /// per-table owner fallback); every other actor only carries its token authority.
    /// </summary>
    private static Autheris.Domain.Security.ConsentRevocationAuthority CallerAuthority(Sid actor) =>
        actor == Admin
            ? Autheris.Domain.Security.ConsentRevocationAuthority.ForVerifiedRevocation("ContainerOwner")
            : TokenAuthority(actor);

    private Task InvokeAsync(string entry, Guid consentId, Sid actor)
    {
        var caller = CallerAuthority(actor);
        return entry switch
        {
            "RevokeConsentAsync" => _repo.RevokeConsentAsync(consentId, actor, "r", caller),
            "ReplaceConsentsAsync" => _repo.ReplaceConsentsAsync([consentId], [], actor, "r", caller),
            _ => _repo.RevokeSystemConsentAsync(consentId, SystemConsentOwner.OriginRequest(SyncMarker), actor, "r")
        };
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("RevokeConsentAsync")]
    [InlineData("ReplaceConsentsAsync")]
    [InlineData("RevokeSystemConsentAsync")]
    public async Task Revoke_Audit_Decision_Literal_Is_Identical_Across_Dialects(string entry)
    {
        // DEF-T-02 / DEF-SC-07 (PostgreSQL runtime; the IL check over all dialects is in the Architecture project).
        await EnsureTableAsync();
        var consent = await CreateConsentAsync();
        if (entry == "RevokeSystemConsentAsync")
        {
            await MarkSystemConsentAsync(consent.Id);
        }

        await InvokeAsync(entry, consent.Id, Admin);

        var audit = (await AuditAsync("CONSENT_REVOKED")).ShouldHaveSingleItem();
        audit.Decision.ShouldBe("REVOKED");
        ConsentGrantSqlCore.RevokedDecision.ShouldBe("REVOKED");
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("RevokeConsentAsync")]
    [InlineData("ReplaceConsentsAsync")]
    public async Task Revoke_Already_Revoked_Is_NoOp_Without_Audit_Epoch_Or_Eviction(string entry)
    {
        // DEF-T-05 / DEF-SC-05 (PERS-05).
        await EnsureTableAsync();
        var consent = await CreateConsentAsync();
        await InvokeAsync(entry, consent.Id, Admin);
        var epoch = await _repo.GetTableEpochAsync(_table);
        var audits = (await AuditAsync("CONSENT_REVOKED")).Count;

        await InvokeAsync(entry, consent.Id, Admin);

        (await _repo.GetTableEpochAsync(_table)).ShouldBe(epoch);
        (await AuditAsync("CONSENT_REVOKED")).Count.ShouldBe(audits);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("RevokeConsentAsync")]
    [InlineData("ReplaceConsentsAsync")]
    public async Task Revoke_Unauthorized_Approver_Leaves_No_State_Change_All_Dialects(string entry)
    {
        // DEF-T-08 (PostgreSQL).
        await EnsureTableAsync();
        var consent = await CreateConsentAsync();
        var epochBefore = await _repo.GetTableEpochAsync(_table);

        await Should.ThrowAsync<ConsentRevocationForbiddenException>(() => InvokeAsync(entry, consent.Id, new Sid("S-1-5-21-MALLORY")));

        (await IsRevokedAsync(consent.Id)).ShouldBeFalse();
        (await _repo.GetTableEpochAsync(_table)).ShouldBe(epochBefore);
        (await AuditAsync("CONSENT_REVOKED")).ShouldBeEmpty();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task ReplaceConsents_PostgreSql_Evicts_MetadataCache()
    {
        // DEF-01 / DEF-T-09: ReplaceConsentsAsync evicts the cached table metadata like PG/MSSQL (applied on commit).
        await EnsureTableAsync();
        var consent = await CreateConsentAsync();
        (await _repo.GetTableMetadataAsync(_table))!.Table.Description.ShouldBe("before");
        await ExecAsync("UPDATE TABLES SET description = 'evicted-and-reloaded' WHERE id = @id", ("@id", _tableId.ToString()));

        await _repo.ReplaceConsentsAsync([consent.Id], [], Admin, "evict", CallerAuthority(Admin));

        (await _repo.GetTableMetadataAsync(_table))!.Table.Description.ShouldBe("evicted-and-reloaded");
    }
}
