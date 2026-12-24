namespace Autheris.Tests.Unit.Governance.Grants.Records;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Common;
using Autheris.Domain.Grants;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class GrantRecordExportAndVerifyTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 7, 1, 10, 0, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions CaseInsensitiveJson = new() { PropertyNameCaseInsensitive = true };

    [Fact]
    public async Task ExportForGrantAsync_ReturnsLifecycleRecords_KeyIds_ChainVerified_AndCorrelatedAuditEntries()
    {
        var clock = new FakeTimeProvider(BaseTime);
        var signer = EcdsaGrantRecordSigner.CreateEphemeral("key-v1");
        var store = new InMemoryGrantRecordStore();
        var writer = new GrantWriter(store, signer, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Identity.Attributes.IConsentMaterializationGuard>(), clock);
        var verifier = new GrantChainVerifier(store, signer);
        var auditRepo = new InMemoryAuditLogRepository();
        var service = new GrantRecordExportService(store, signer, verifier, auditRepo);

        var grantAId = Guid.NewGuid();
        var grantBId = Guid.NewGuid();
        var consentA = BuildConsent(grantAId, BaseTime, BaseTime.AddDays(30));
        var consentB = BuildConsent(grantBId, BaseTime, BaseTime.AddDays(30));

        await using var tx = new StubDbTransaction();
        await writer.GrantAsync(tx, consentA, BuildInput("S-1-5-21-101", "approved", BaseTime));
        await writer.GrantAsync(tx, consentB, BuildInput("S-1-5-21-102", "approved-b", BaseTime.AddMinutes(1)));
        await AppendRenewedRecordAsync(store, signer, consentA, BaseTime.AddDays(1), BaseTime.AddDays(45));
        await writer.RecordExpiryAsync(tx, consentA, BuildInput("system:expiry", "EXPIRED", BaseTime.AddDays(45)));
        await writer.RevokeAsync(tx, consentA, BuildInput("S-1-5-21-admin", "REVOKED", BaseTime.AddDays(46)));

        auditRepo.Add(new AuditLogEntry
        {
            Id = Guid.NewGuid(),
            OccurredAt = BaseTime.AddHours(2),
            EventType = "DATA_READ",
            ActorSid = new Sid("S-1-5-21-user1"),
            TargetTable = "analytics.sales.orders",
            Decision = "ALLOW",
            TraceId = "trace-match-1",
            DetailsJson = JsonSerializer.Serialize(new
            {
                grants = new[]
                {
                    new { grantId = grantAId.ToString("D"), grantValidFrom = BaseTime, grantValidUntil = BaseTime.AddDays(30) }
                }
            })
        });
        auditRepo.Add(new AuditLogEntry
        {
            Id = Guid.NewGuid(),
            OccurredAt = BaseTime.AddHours(3),
            EventType = "DATA_READ",
            ActorSid = new Sid("S-1-5-21-user2"),
            TargetTable = "analytics.sales.orders",
            Decision = "ALLOW",
            TraceId = "trace-other-grant",
            DetailsJson = JsonSerializer.Serialize(new
            {
                grants = new[]
                {
                    new { grantId = grantBId.ToString("D"), grantValidFrom = BaseTime, grantValidUntil = BaseTime.AddDays(30) }
                }
            })
        });
        var bundle = await service.ExportForGrantAsync(grantAId);

        bundle.ShouldNotBeNull();
        bundle.GrantId.ShouldBe(grantAId);
        bundle.ChainVerified.ShouldBeTrue();
        bundle.Verification.IsValid.ShouldBeTrue();
        bundle.Verification.VerifiedCount.ShouldBe(4);
        bundle.KeyIds.ShouldBe(["key-v1"]);
        bundle.Records.Select(r => r.RecordType).ShouldBe(
        [
            GrantRecordType.Issued,
            GrantRecordType.Renewed,
            GrantRecordType.Expired,
            GrantRecordType.Revoked
        ]);
        bundle.CorrelatedAuditEntries.Count.ShouldBe(1);
        bundle.CorrelatedAuditEntries[0].TraceId.ShouldBe("trace-match-1");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExportForGrantAsync_DoesNotReportRecordsBeforeTheLegacyHeadAsTampered()
    {
        var clock = new FakeTimeProvider(BaseTime);
        var signer = EcdsaGrantRecordSigner.CreateEphemeral("key-v1");
        var store = new InMemoryGrantRecordStore();
        var writer = new GrantWriter(store, signer, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Identity.Attributes.IConsentMaterializationGuard>(), clock);
        var service = new GrantRecordExportService(store, signer, new GrantChainVerifier(store, signer), new InMemoryAuditLogRepository());
        var grantId = Guid.NewGuid();
        await using var tx = new StubDbTransaction();
        await writer.GrantAsync(tx, BuildConsent(grantId, BaseTime, BaseTime.AddDays(30)), BuildInput("S-1-5-21-101", "approved", BaseTime));
        store.MakeLegacy(0);

        (await service.ExportForGrantAsync(grantId))!.ChainVerified.ShouldBeFalse();

        var head = (await store.ReadChainAsync())[0];
        store.LegacyHead = new Autheris.Domain.Audit.LegacyChainHead("migration", head.Seq, head.RecordHash);
        var verified = (await service.ExportForGrantAsync(grantId))!;
        verified.ChainVerified.ShouldBeTrue();
        verified.Verification.NotReverifiableCount.ShouldBe(1);
        verified.Verification.VerifiedCount.ShouldBe(0);
        verified.Verification.Note.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExportForGrantAsync_StillFailsARecordAfterTheLegacyHead()
    {
        var clock = new FakeTimeProvider(BaseTime);
        var signer = EcdsaGrantRecordSigner.CreateEphemeral("key-v1");
        var store = new InMemoryGrantRecordStore();
        var writer = new GrantWriter(store, signer, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Identity.Attributes.IConsentMaterializationGuard>(), clock);
        var service = new GrantRecordExportService(store, signer, new GrantChainVerifier(store, signer), new InMemoryAuditLogRepository());
        var grantId = Guid.NewGuid();
        var consent = BuildConsent(grantId, BaseTime, BaseTime.AddDays(30));
        await using var tx = new StubDbTransaction();
        await writer.GrantAsync(tx, consent, BuildInput("S-1-5-21-101", "approved", BaseTime));
        await AppendRenewedRecordAsync(store, signer, consent, BaseTime.AddDays(1), BaseTime.AddDays(45));
        var chain = await store.ReadChainAsync();
        store.LegacyHead = new Autheris.Domain.Audit.LegacyChainHead("migration", chain[0].Seq, chain[0].RecordHash);
        store.MakeLegacy(1);

        (await service.ExportForGrantAsync(grantId))!.ChainVerified.ShouldBeFalse();
    }

    [Fact]
    public async Task ExportForGrantAsync_FlagsAnAuditWindowThatMayMissOlderEntries()
    {
        var clock = new FakeTimeProvider(BaseTime);
        var signer = EcdsaGrantRecordSigner.CreateEphemeral("key-v1");
        var store = new InMemoryGrantRecordStore();
        var writer = new GrantWriter(store, signer, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Identity.Attributes.IConsentMaterializationGuard>(), clock);
        var auditRepo = new InMemoryAuditLogRepository();
        var service = new GrantRecordExportService(store, signer, new GrantChainVerifier(store, signer), auditRepo);
        var grantId = Guid.NewGuid();
        await using var tx = new StubDbTransaction();
        await writer.GrantAsync(tx, BuildConsent(grantId, BaseTime, BaseTime.AddDays(30)), BuildInput("S-1-5-21-101", "approved", BaseTime));

        for (var i = 0; i < 1001; i++)
        {
            auditRepo.Add(new AuditLogEntry
            {
                Id = Guid.NewGuid(), OccurredAt = BaseTime.AddMinutes(i), EventType = "DATA_READ", ActorSid = new Sid("S-1-5-21-user1"),
                TargetTable = "analytics.sales.orders", Decision = "ALLOW", TraceId = "t" + i, DetailsJson = "{}"
            });
        }

        var bundle = await service.ExportForGrantAsync(grantId);

        bundle.ShouldNotBeNull();
        bundle.CorrelatedAuditEntriesTruncated.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task VerifyAsync_SupportsRotatedPreviousPublicKeys_AndValidatesSignedBundle()
    {
        var (priv1, pub1) = GenerateEcdsaPemPair();
        var (priv2, _) = GenerateEcdsaPemPair();

        var signerKey1 = EcdsaGrantRecordSigner.FromPem(priv1, "key-old");
        var rotatedSigner = EcdsaGrantRecordSigner.FromPem(
            priv2,
            "key-new",
            new Dictionary<string, string>(StringComparer.Ordinal) { ["key-old"] = pub1 });

        var store = new InMemoryGrantRecordStore();
        var clock = new FakeTimeProvider(BaseTime);
        var consentId = Guid.NewGuid();
        var consent = BuildConsent(consentId, BaseTime, BaseTime.AddDays(30));

        await using var tx = new StubDbTransaction();
        var writerOld = new GrantWriter(store, signerKey1, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Identity.Attributes.IConsentMaterializationGuard>(), clock);
        await writerOld.GrantAsync(tx, consent, BuildInput("S-1-5-21-101", "approved", BaseTime));

        var writerNew = new GrantWriter(store, rotatedSigner, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Identity.Attributes.IConsentMaterializationGuard>(), clock);
        await writerNew.RevokeAsync(tx, consent, BuildInput("S-1-5-21-admin", "revoked", BaseTime.AddDays(5)));

        var service = new GrantRecordExportService(
            store,
            rotatedSigner,
            new GrantChainVerifier(store, rotatedSigner),
            new InMemoryAuditLogRepository());

        var bundle = await service.ExportForGrantAsync(consentId);
        bundle.ShouldNotBeNull();
        bundle.KeyIds.ShouldBe(["key-old", "key-new"]);
        bundle.ChainVerified.ShouldBeTrue();

        var verifyResult = await service.VerifyAsync(
            new GrantRecordVerifyRequest(GrantId: consentId, Records: bundle.Records));

        verifyResult.ShouldNotBeNull();
        verifyResult.IsValid.ShouldBeTrue();
        verifyResult.VerifiedCount.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task VerifyAsync_FailsClosedOnTamperedPayload_Hash_Signature_AndUnknownKey()
    {
        var signer = EcdsaGrantRecordSigner.CreateEphemeral("key-v1");
        var store = new InMemoryGrantRecordStore();
        var clock = new FakeTimeProvider(BaseTime);
        var consentId = Guid.NewGuid();
        var consent = BuildConsent(consentId, BaseTime, BaseTime.AddDays(30));

        await using var tx = new StubDbTransaction();
        var writer = new GrantWriter(store, signer, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Identity.Attributes.IConsentMaterializationGuard>(), clock);
        var issued = await writer.GrantAsync(tx, consent, BuildInput("S-1-5-21-101", "approved", BaseTime));

        var service = new GrantRecordExportService(
            store,
            signer,
            new GrantChainVerifier(store, signer),
            new InMemoryAuditLogRepository());

        var tamperedPayload = await service.VerifyAsync(
            new GrantRecordVerifyRequest(GrantId: consentId, Records: [issued with { RequestedBy = "S-1-5-21-attacker" }]));
        tamperedPayload!.IsValid.ShouldBeFalse();
        tamperedPayload.FailureReason.ShouldBe("Record hash mismatch.");

        var tamperedHash = await service.VerifyAsync(
            new GrantRecordVerifyRequest(GrantId: consentId, Records: [issued with { RecordHash = new string('f', 64) }]));
        tamperedHash!.IsValid.ShouldBeFalse();
        tamperedHash.FailureReason.ShouldBe("Record hash mismatch.");

        var tamperedSignature = await service.VerifyAsync(
            new GrantRecordVerifyRequest(GrantId: consentId, Records: [issued with { Signature = Convert.ToBase64String(new byte[64]) }]));
        tamperedSignature!.IsValid.ShouldBeFalse();
        tamperedSignature.FailureReason.ShouldBe("Invalid grant record signature.");

        var unknownKey = await service.VerifyAsync(
            new GrantRecordVerifyRequest(GrantId: consentId, Records: [issued with { KeyId = "unknown-key-id" }]));
        unknownKey!.IsValid.ShouldBeFalse();
        unknownKey.FailureReason.ShouldBe("Invalid grant record signature.");
    }

    [Theory]
    [InlineData("SecurityAuditor")]
    [InlineData("GovernanceAdmin")]
    [InlineData("GatewayAdmin")]
    [Trait("Category", "Security")]
    public async Task Endpoints_AllowAuthorizedRoles_AndReturnBundleAndVerification(string role)
    {
        var (service, consentId) = await SeedServiceAsync();
        var ctx = CreateHttpContext(role);

        var exportResult = await ConsentWorkflowAdminEndpoints.ExportGrantRecordAsync(consentId, ctx, service);
        await exportResult.ExecuteAsync(ctx);
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);

        ctx.Response.Body.Position = 0;
        var bundle = await JsonSerializer.DeserializeAsync<GrantRecordExportBundle>(
            ctx.Response.Body,
            CaseInsensitiveJson);
        bundle.ShouldNotBeNull();
        bundle.GrantId.ShouldBe(consentId);
        bundle.ChainVerified.ShouldBeTrue();

        var verifyCtx = CreateHttpContext(role);
        var verifyResult = await ConsentApiEndpoints.VerifyGrantRecordsRangeAsync(
            new GrantRecordVerifyRequest(GrantId: consentId, Records: bundle.Records),
            verifyCtx,
            service);
        await verifyResult.ExecuteAsync(verifyCtx);
        verifyCtx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Endpoints_DenyUnauthorizedRoles_AndAnswerUnknownGrantWithNotFound()
    {
        var (service, grantId) = await SeedServiceAsync();

        // Unauthenticated caller -> 401
        var unauthCtx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        unauthCtx.Response.Body = new MemoryStream();
        await (await ConsentWorkflowAdminEndpoints.ExportGrantRecordAsync(grantId, unauthCtx, service)).ExecuteAsync(unauthCtx);
        unauthCtx.Response.StatusCode.ShouldBe(StatusCodes.Status401Unauthorized);

        // Unauthorized role -> 403
        var lowPrivCtx = CreateHttpContext("DataConsumer");
        await (await ConsentWorkflowAdminEndpoints.ExportGrantRecordAsync(grantId, lowPrivCtx, service)).ExecuteAsync(lowPrivCtx);
        lowPrivCtx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);

        // Unknown grantId -> 404 GRANT_NOT_FOUND
        var notFoundCtx = CreateHttpContext("SecurityAuditor");
        await (await ConsentWorkflowAdminEndpoints.ExportGrantRecordAsync(Guid.NewGuid(), notFoundCtx, service)).ExecuteAsync(notFoundCtx);
        notFoundCtx.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
        notFoundCtx.Response.Body.Position = 0;
        using var notFoundDoc = await JsonDocument.ParseAsync(notFoundCtx.Response.Body);
        notFoundDoc.RootElement.GetProperty("code").GetString().ShouldBe(ConsentDecisionErrorCodes.GrantNotFound);
    }

    private static async Task<(GrantRecordExportService Service, Guid GrantId)> SeedServiceAsync()
    {
        var signer = EcdsaGrantRecordSigner.CreateEphemeral("key-v1");
        var store = new InMemoryGrantRecordStore();
        var clock = new FakeTimeProvider(BaseTime);
        var writer = new GrantWriter(store, signer, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Identity.Attributes.IConsentMaterializationGuard>(), clock);
        var grantA = Guid.NewGuid();
        var grantB = Guid.NewGuid();
        await using var tx = new StubDbTransaction();
        await writer.GrantAsync(tx, BuildConsent(grantA, BaseTime, BaseTime.AddDays(30)), BuildInput("S-1-5-21-1", "approved", BaseTime));
        await writer.GrantAsync(tx, BuildConsent(grantB, BaseTime, BaseTime.AddDays(30)), BuildInput("S-1-5-21-2", "approved", BaseTime));
        var service = new GrantRecordExportService(store, signer, new GrantChainVerifier(store, signer), new InMemoryAuditLogRepository());
        return (service, grantA);
    }

    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    [Fact]
    [Trait("Category", "Security")]
    public void LegacyBodyTenantId_IsRejectedAsUnknownMember()
    {
        // SEC-1625-12: the verify body has no tenant member; a legacy tenantId is rejected as an unknown member.
        Should.Throw<JsonException>(() => JsonSerializer.Deserialize<GrantRecordVerifyRequest>(
            """{"grantId":null,"tenantId":"tenant-b"}""", WebJson));
    }

    private static DefaultHttpContext CreateHttpContext(string role)
    {
        var ctx = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim("sub", "S-1-5-21-auditor"),
                new Claim(ClaimTypes.Role, role)
            ], "Test"))
        };
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static Consent BuildConsent(Guid consentId, DateTimeOffset validFrom, DateTimeOffset validTo) =>
        new()
        {
            Id = consentId,
            TableId = Guid.NewGuid(),
            TableIdentifier = new TableIdentifier("analytics", "sales", "orders"),
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-1-5-21-101"),
            ValidFrom = validFrom,
            ValidTo = validTo,
            GrantSource = ConsentGrantSource.ConsentRequest
        };

    private static GrantRecordInput BuildInput(string requestedBy, string decision, DateTimeOffset decidedAt) =>
        new(
            "{}",
            requestedBy,
            JsonSerializer.Serialize(new { decision }),
            decidedAt,
            ObjectId: "analytics.sales.orders",
            GranteeType: "User",
            GranteeRef: "S-1-5-21-101");

    private static async Task AppendRenewedRecordAsync(
        InMemoryGrantRecordStore store,
        IGrantRecordSigner signer,
        Consent consent,
        DateTimeOffset validFrom,
        DateTimeOffset validUntil)
    {
        await using var tx = new StubDbTransaction();
        var (lastSeq, lastHash) = await store.LockAndReadHeadAsync(tx);
        var seq = lastSeq + 1;
        var draft = new GrantRecord(
            seq,
            Guid.NewGuid(),
            GrantRecordType.Renewed,
            consent.Id,
            null,
            consent.GrantSource,
            null,
            consent.GranteeType.ToString(),
            consent.GranteeSid?.Value ?? string.Empty,
            consent.TableIdentifier.ToString(),
            "{}",
            validFrom,
            validUntil,
            "S-1-5-21-admin",
            "{\"action\":\"RENEWED\"}",
            validFrom,
            validFrom,
            lastHash,
            string.Empty,
            string.Empty,
            signer.ActiveKeyId);
        var hash = GrantRecordChain.ComputeRecordHash(draft);
        var sig = signer.Sign(System.Text.Encoding.UTF8.GetBytes(hash));
        var signed = draft with { RecordHash = hash, Signature = sig.Signature, KeyId = sig.KeyId };
        await store.AppendRecordAndAdvanceHeadAsync(tx, signed);
    }

    private static (string PrivatePem, string PublicPem) GenerateEcdsaPemPair()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (ecdsa.ExportPkcs8PrivateKeyPem(), ecdsa.ExportSubjectPublicKeyInfoPem());
    }

    private sealed class InMemoryGrantRecordStore : IGrantRecordStore
    {
        private readonly List<GrantRecord> _chain = [];

        public Task<(long LastSeq, string LastHash)> LockAndReadHeadAsync(DbTransaction transaction, CancellationToken ct = default)
        {
            if (_chain.Count == 0)
            {
                return Task.FromResult((0L, GrantRecordChain.GenesisHash));
            }

            var last = _chain[^1];
            return Task.FromResult((last.Seq, last.RecordHash));
        }

        public Task AppendRecordAndAdvanceHeadAsync(DbTransaction transaction, GrantRecord record, CancellationToken ct = default)
        {
            _chain.Add(record);
            return Task.CompletedTask;
        }

        public Task UpdateConsentGrantRecordSeqAsync(DbTransaction transaction, Guid consentId, long seq, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task InsertConsentRowAsync(DbTransaction transaction, Consent consent, long grantRecordSeq, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<GrantRecord>> ReadChainAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GrantRecord>>([.. _chain.OrderBy(r => r.Seq)]);

        public Autheris.Domain.Audit.LegacyChainHead? LegacyHead { get; set; }

        public Task<Autheris.Domain.Audit.LegacyChainHead?> ReadLegacyChainHeadAsync(CancellationToken ct = default) => Task.FromResult(LegacyHead);

        /// <summary>Stands in for a record written with the previous canonical layout: its content no longer matches its stored hash.</summary>
        public void MakeLegacy(int index) => _chain[index] = _chain[index] with { ScopeJson = "{\"previousLayout\":true}" };
    }

    private sealed class InMemoryAuditLogRepository : IAuditLogRepository
    {
        private readonly List<AuditLogEntry> _entries = [];

        public void Add(AuditLogEntry entry) => _entries.Add(entry);

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            _entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAuditEventAsync(AuditLogEntry entry, DbTransaction existingTx, CancellationToken ct = default) =>
            RecordAuditEventAsync(entry, ct);

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, CancellationToken ct = default) =>
            QueryAuditLogsAsync(limit: limit, ct: ct);

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null,
            Sid? actorSid = null,
            DateTimeOffset? since = null,
            int limit = 1000,
            CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(
                _entries
                    .Where(e => (true))
                    .Take(limit)
                    .ToArray());

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default) => Task.FromResult(true);

        public Task<Autheris.Application.Governance.Paging.AuditLogPage> QueryAuditLogPageAsync(Autheris.Application.Governance.Paging.AuditLogPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class StubDbTransaction : DbTransaction
    {
        public override IsolationLevel IsolationLevel => IsolationLevel.Serializable;
        protected override DbConnection DbConnection => throw new NotSupportedException();
        public override void Commit() { }
        public override void Rollback() { }
    }
}
