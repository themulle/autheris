using Autheris.Tests.Common;
using System.Text;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance;

/// <summary>
/// Round 4 (FIX-O): core-side parts of E-05 / EX-02 (marker-based consent queries and system revocation in the
/// SQLite repository) and EX-16 (secret provider exception messages without the secret reference).
/// </summary>
public sealed class MarkerConsentRevocationAndSecretRedactionTests : IDisposable
{
    // The former marker request id of the sync consents; since step 0003 a consent carrying it is an ordinary consent.
    private static readonly Guid FormerSyncMarker = new("0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19");
    private static readonly SystemConsentOwner Sync = SystemConsentOwner.OpenMetadataSync;
    private static readonly TableIdentifier SeededTable = new("finance", "dbo", "finance_table_1");

    private readonly PostgreSqlGovernanceRepository _repository = GovernanceTestDatabase.CreateRepository(new EpochValidationService());

    public void Dispose() => _repository.Dispose();

    private Task<Consent> CreateSyncConsentAsync(string granteeSid, DateTimeOffset? validTo = null) =>
        CreateConsentAsync(null, granteeSid, validTo, ConsentGrantSource.OpenMetadataSync);

    private async Task<Consent> CreateConsentAsync(Guid? consentRequestId, string granteeSid, DateTimeOffset? validTo = null, ConsentGrantSource grantSource = ConsentGrantSource.ConsentRequest)
    {
        var meta = await _repository.GetTableMetadataAsync(SeededTable);
        meta.ShouldNotBeNull();
        return await _repository.CreateConsentAsync(new Consent
        {
            TenantId = Autheris.Tests.Common.TestTenants.Default,
            TableId = meta.Table.Id,
            TableIdentifier = SeededTable,
            ConsentRequestId = consentRequestId,
            GrantSource = grantSource,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(granteeSid),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = validTo ?? DateTimeOffset.UtcNow.AddDays(300)
        });
    }

    [Fact]
    public async Task E05_GetActiveSystemConsents_ReturnsAllSyncConsents_WithoutSubjectFilter()
    {
        var syncA = await CreateSyncConsentAsync("S-1-5-21-R4-DELETED-USER");
        var syncB = await CreateSyncConsentAsync("S-1-5-21-R4-OTHER-USER");
        var manual = await CreateConsentAsync(null, "S-1-5-21-R4-MANUAL");
        var formerMarker = await CreateConsentAsync(FormerSyncMarker, "S-1-5-21-R4-FORMER-MARKER");
        var expired = await CreateSyncConsentAsync("S-1-5-21-R4-EXPIRED", DateTimeOffset.UtcNow.AddMinutes(1));

        var result = await _repository.GetActiveSystemConsentsAsync(Sync, DateTimeOffset.UtcNow.AddMinutes(2));

        result.Select(c => c.Id).ShouldContain(syncA.Id);
        result.Select(c => c.Id).ShouldContain(syncB.Id);
        result.Select(c => c.Id).ShouldNotContain(manual.Id);
        result.Select(c => c.Id).ShouldNotContain(formerMarker.Id, "the former marker request id owns nothing any more");
        result.Select(c => c.Id).ShouldNotContain(expired.Id);
        result.ShouldAllBe(c => c.GrantSource == ConsentGrantSource.OpenMetadataSync && c.ConsentRequestId == null);
        result.Single(c => c.Id == syncA.Id).TableIdentifier.ShouldBe(SeededTable);
    }

    [Fact]
    public async Task E05_RevokeSystemConsent_RevokesSyncConsent_WithoutDataOwnerRole()
    {
        var sync = await CreateSyncConsentAsync("S-1-5-21-R4-SYNC-GRANTEE");

        var revoked = await _repository.RevokeSystemConsentAsync(sync.Id, Sync, new Sid("system:openmetadata-sync"), "test");

        revoked.ShouldBeTrue();
        (await _repository.GetConsentByIdAsync(sync.Id))!.IsRevoked.ShouldBeTrue();
        (await _repository.GetActiveSystemConsentsAsync(Sync, DateTimeOffset.UtcNow)).Select(c => c.Id).ShouldNotContain(sync.Id);
    }

    [Fact]
    public async Task E05_RevokeSystemConsent_CannotRevokeManualConsent()
    {
        var manual = await CreateConsentAsync(null, "S-1-5-21-R4-MANUAL-2");
        var formerMarker = await CreateConsentAsync(Guid.NewGuid(), "S-1-5-21-R4-FORMER-MARKER-2");

        (await _repository.RevokeSystemConsentAsync(manual.Id, Sync, new Sid("system:openmetadata-sync"), "attack")).ShouldBeFalse();
        (await _repository.RevokeSystemConsentAsync(formerMarker.Id, Sync, new Sid("system:openmetadata-sync"), "attack")).ShouldBeFalse();

        (await _repository.GetConsentByIdAsync(manual.Id))!.IsRevoked.ShouldBeFalse();
        (await _repository.GetConsentByIdAsync(formerMarker.Id))!.IsRevoked.ShouldBeFalse();
    }

    /// <summary>Issue #1814 (DB-22): the default owner owns nothing; a system read or revocation with it is refused (fail closed).</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task E05_DefaultSystemConsentOwner_IsRefused()
    {
        var sync = await CreateSyncConsentAsync("S-1-5-21-R4-DEFAULT-OWNER");

        await Should.ThrowAsync<ArgumentException>(() => _repository.GetActiveSystemConsentsAsync(default, DateTimeOffset.UtcNow));
        await Should.ThrowAsync<ArgumentException>(() => _repository.RevokeSystemConsentAsync(sync.Id, default, new Sid("system:x"), "x"));
        (await _repository.GetConsentByIdAsync(sync.Id))!.IsRevoked.ShouldBeFalse();
    }

    private static DefaultEnvironmentSecretProvider CreateSecretProvider(string environmentName)
    {
        IHostEnvironment env = new TestHostEnvironment(environmentName);
        return new DefaultEnvironmentSecretProvider(new ConfigurationBuilder().Build(), env);
    }

    [Fact]
    public void EX16_UnresolvedSecret_ExceptionMessage_DoesNotContainReferenceOrRawToken()
    {
        // A raw token mistakenly configured instead of a reference must not end up in exception messages (and logs).
        const string rawToken = "eyJhbGciOiJIUzI1NiJ9.r4-raw-token-value";
        var provider = CreateSecretProvider(Environments.Production);

        var ex = Should.Throw<InvalidOperationException>(() => provider.GetSecretBytes(rawToken));

        ex.Message.ShouldContain("Security error");
        ex.Message.ShouldNotContain(rawToken);
        ex.Message.ShouldNotContain("r4-raw-token-value");
        ex.Message.ShouldContain($"length {rawToken.Length}");
    }

    [Fact]
    public void EX16_UnresolvedInstanceSecret_ExceptionMessage_DoesNotContainReference()
    {
        const string reference = "instance:webhook-secret:r4-instance-xyz";
        var provider = CreateSecretProvider(Environments.Production);

        var ex = Should.Throw<InvalidOperationException>(() => provider.GetSecretBytes(reference));

        ex.Message.ShouldNotContain("r4-instance-xyz");
    }

    [Fact]
    public void EX16_ResolvedSecret_StillWorks()
    {
        IHostEnvironment env = new TestHostEnvironment(Environments.Production);
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection([new KeyValuePair<string, string?>("r4:om-token", "resolved")])
            .Build();
        var provider = new DefaultEnvironmentSecretProvider(configuration, env);

        Encoding.UTF8.GetString(provider.GetSecretBytes("r4:om-token")).ShouldBe("resolved");
    }
}
