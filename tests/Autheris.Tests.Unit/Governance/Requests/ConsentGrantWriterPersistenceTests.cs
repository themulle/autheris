using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Common;
using Autheris.Domain.Grants;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Requests;

/// <summary>
/// SEC-1627-6: the UPPER_SNAKE wire spelling is an HTTP/MCP egress concern only. Persisted grant records (and with them the
/// hashed and signed bytes) keep the PascalCase enum name.
/// </summary>
[Trait("Category", "Security")]
public sealed class ConsentGrantWriterPersistenceTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-22T12:00:00Z");
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");

    [Fact]
    public async Task GrantRecord_GranteeType_StaysPascalCase()
    {
        var store = new CapturingStore();
        var writer = new GrantWriter(store, EcdsaGrantRecordSigner.CreateEphemeral("test-key"), Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Identity.Attributes.IConsentMaterializationGuard>(), new Microsoft.Extensions.Time.Testing.FakeTimeProvider(Now));
        var consent = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = Orders,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.ServicePrincipal,
            GranteeSid = new Sid("sp-1"),
            ValidFrom = Now,
            ValidTo = Now.AddDays(5),
            CreatedBySid = new Sid("admin")
        };
        var input = new GrantRecordInput("{}", "admin", "{}", Now, RecordType: GrantRecordType.Issued);

        using var tx = new DummyDbTransaction();
        var record = await writer.InsertAndGrantAsync(tx, consent, input);

        record.GranteeType.ShouldBe("ServicePrincipal");
        store.Appended.Single().GranteeType.ShouldBe("ServicePrincipal");
        store.Appended.Single().GranteeType.ShouldNotBe("SERVICE_PRINCIPAL");
    }

    [Fact]
    public async Task DataGrantApplier_GrantRecordInput_GranteeType_StaysPascalCase()
    {
        GrantRecordInput? captured = null;
        var writer = NullFake.Create<IGrantWriter>((m, args) =>
        {
            if (m.Name == nameof(IGrantWriter.InsertAndGrantAsync))
            {
                captured = (GrantRecordInput)args![2]!;
                var consent = (Consent)args[1]!;
                return Task.FromResult(new GrantRecord(
1, Guid.NewGuid(), GrantRecordType.Issued, consent.Id, consent.ConsentRequestId,
                    consent.GrantSource, null, captured.GranteeType!, captured.GranteeRef!, Orders.ToString(), "{}",
                    consent.ValidFrom, consent.ValidTo, "admin", "{}", Now, Now, GrantRecordChain.GenesisHash));
            }

            return NullFake.UseDefault;
        });
        var request = new ConsentRequest
        {
            Id = Guid.NewGuid(),
            TableId = Guid.NewGuid(),
            TableIdentifier = Orders,
            RequesterSid = new Sid("sp-1"),
            RequestedGranteeType = GranteeType.ServicePrincipal,
            RequestedGranteeRef = "sp-1",
            BusinessJustification = "Service principal access.",
            RequestKind = ConsentRequestKind.Data,
            GrantKind = PermissionGrantKind.Data
        };
        using var rawTx = new DummyDbTransaction();
        var tx = NullFake.Create<IGovernanceTransaction>((m, _) =>
            m.Name == "get_" + nameof(IGovernanceTransaction.Transaction) ? rawTx : NullFake.UseDefault);

        var applier = new DataGrantApplier(writer, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Governance.Requests.IConsentExtrasWriter>(), Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Common.Interfaces.IClassificationRepository>(), metadataRepository: null);
        await applier.ApplyAsync(tx, new ApprovedPermission(request, new Sid("owner"), ApproverCapacity.DataOwner, SelfGrant: false, Now, Now, Now.AddDays(30)));

        captured.ShouldNotBeNull();
        captured.GranteeType.ShouldBe("ServicePrincipal");
    }

    private sealed class CapturingStore : IGrantRecordStore
    {
        public List<GrantRecord> Appended { get; } = [];

        public Task<(long LastSeq, string LastHash)> LockAndReadHeadAsync(DbTransaction transaction, CancellationToken ct = default) =>
            Task.FromResult((0L, GrantRecordChain.GenesisHash));

        public Task AppendRecordAndAdvanceHeadAsync(DbTransaction transaction, GrantRecord record, CancellationToken ct = default)
        {
            Appended.Add(record);
            return Task.CompletedTask;
        }

        public Task UpdateConsentGrantRecordSeqAsync(DbTransaction transaction, Guid consentId, long seq, CancellationToken ct = default) => Task.CompletedTask;

        public Task InsertConsentRowAsync(DbTransaction transaction, Consent consent, long grantRecordSeq, CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<GrantRecord>> ReadChainAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GrantRecord>>(Appended);
    }

    private sealed class DummyDbTransaction : DbTransaction
    {
        public override System.Data.IsolationLevel IsolationLevel => System.Data.IsolationLevel.ReadCommitted;
        protected override DbConnection? DbConnection => null;
        public override void Commit() { }
        public override void Rollback() { }
    }
}
