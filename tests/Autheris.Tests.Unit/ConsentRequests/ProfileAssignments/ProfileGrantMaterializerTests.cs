namespace Autheris.Tests.Unit.ConsentRequests.ProfileAssignments;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.ProfileAssignments;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Grants;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class ProfileGrantMaterializerTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 11, 15, 10, 0, 0, TimeSpan.Zero);
    private static readonly Sid Requester = new("S-1-5-21-USER-ALICE");
    private static readonly Sid Owner = new("S-1-5-21-OWNER-A");

    [Fact]
    public async Task MaterializeProfileAsync_FutureValidFrom_IsPreservedOnConsentAndGrantRecord()
    {
        var fx = new MaterializerFixture();
        var futureStart = FixedNow.AddDays(4);

        await fx.MaterializeAsync(fx.Profile(), validFrom: futureStart);

        var consent = fx.Inserted.ShouldHaveSingleItem();
        consent.ValidFrom.ShouldBe(futureStart);
        consent.IsActive(FixedNow.AddDays(3), IndividualGrantLimits.Unbounded).ShouldBeFalse();
        consent.IsActive(futureStart, IndividualGrantLimits.Unbounded).ShouldBeTrue();
        fx.LastGrantInput!.ValidFrom.ShouldBe(futureStart);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaterializeProfileAsync_GrantRecordInput_GranteeType_StaysPascalCase()
    {
        // SEC-1627-6: the wire spelling (USER) never reaches the persisted grant record.
        var fx = new MaterializerFixture();

        await fx.MaterializeAsync(fx.Profile());

        fx.LastGrantInput!.GranteeType.ShouldBe("User");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaterializeProfileAsync_bumps_the_governance_epoch_inside_the_transaction()
    {
        // Other replicas observe an owner grant from the database even when the writer dies before its post-commit invalidation.
        var fx = new MaterializerFixture();

        await fx.MaterializeAsync(fx.Profile());

        fx.EpochBumps.ShouldHaveSingleItem().ShouldBe(fx.Table.Identifier);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaterializeProfileAsync_persists_the_row_scope_of_a_profile_without_write_rules()
    {
        var fx = new MaterializerFixture();
        var scope = new GrantRowScopeEntry("region_match", new Dictionary<string, JsonElement>(StringComparer.Ordinal));

        await fx.MaterializeAsync(fx.Profile(rowScope: [scope]));

        var persisted = fx.PersistedExtras.ShouldHaveSingleItem();
        persisted.RowScope.ShouldHaveSingleItem().PolicyName.ShouldBe("region_match");
        persisted.ShouldBeSameAs(fx.Inserted.Single());
    }

    [Fact]
    public async Task MaterializeProfileAsync_writes_no_extras_for_an_unrestricted_default_profile()
    {
        var fx = new MaterializerFixture();

        await fx.MaterializeAsync(fx.Profile());

        fx.PersistedExtras.ShouldBeEmpty();
        fx.Inserted.Single().ColumnRules.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaterializeProfileAsync_strict_masking_denies_the_sensitive_columns_of_an_explicit_table()
    {
        var fx = new MaterializerFixture();

        await fx.MaterializeAsync(fx.Profile(MaskingPolicyMode.Strict));

        var rules = fx.PersistedExtras.ShouldHaveSingleItem().ColumnRules.ToDictionary(r => r.ColumnName, r => r.AccessLevel);
        rules["ssn"].ShouldBe(ColumnAccessLevel.Deny);
        rules["id"].ShouldBe(ColumnAccessLevel.Clear);
        rules.ContainsKey("hidden_col").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaterializeProfileAsync_unmasked_clears_the_columns_of_an_explicit_table()
    {
        var fx = new MaterializerFixture();

        await fx.MaterializeAsync(fx.Profile(MaskingPolicyMode.Unmasked));

        fx.PersistedExtras.ShouldHaveSingleItem().ColumnRules.ShouldAllBe(r => r.AccessLevel == ColumnAccessLevel.Clear);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(MaskingPolicyMode.Strict)]
    [InlineData(MaskingPolicyMode.Unmasked)]
    [InlineData((MaskingPolicyMode)7)]
    public async Task MaterializeProfileAsync_refuses_a_non_default_masking_mode_on_a_pattern_target(MaskingPolicyMode mode)
    {
        var fx = new MaterializerFixture();

        var ex = await Should.ThrowAsync<ConsentDecisionException>(() => fx.MaterializeAsync(fx.Profile(mode, target: "sales.dbo.*")));

        ex.StatusCode.ShouldBe(422);
        fx.Inserted.ShouldBeEmpty();
    }

    [Fact]
    public async Task MaterializeProfileAsync_default_masking_on_a_pattern_target_creates_a_pattern_grant()
    {
        var fx = new MaterializerFixture();

        await fx.MaterializeAsync(fx.Profile(target: "sales.dbo.*"));

        var consent = fx.Inserted.ShouldHaveSingleItem();
        consent.IsPatternGrant.ShouldBeTrue();
        consent.ColumnSetMode.ShouldBe(ColumnSetMode.AllNonHidden);
    }

    private sealed class MaterializerFixture : IGrantWriter, IProfileAssignmentStore, IConsentExtrasWriter
    {
        public TableMetadata Table { get; } = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "orders"),
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "sales",
                SchemaName = "dbo",
                TableName = "orders",
                IsActive = true
            },
            Columns =
            [
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "id", DataType = "int" },
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "ssn", DataType = "varchar" },
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "hidden_col", DataType = "varchar", DiscoveryHidden = true }
            ]
        }.WithPii("ssn");

        public ProfileGrantMaterializer Materializer { get; }
        public GrantRecordInput? LastGrantInput { get; private set; }
        public List<Consent> Inserted { get; } = [];
        public List<Consent> PersistedExtras { get; } = [];

        public MaterializerFixture()
        {
            var metadata = NullFake.Create<ITableMetadataRepository>((m, _) =>
                m.Name == nameof(ITableMetadataRepository.GetTableMetadataAsync)
                    ? Task.FromResult<TableMetadata?>(Table)
                    : NullFake.UseDefault);
            Materializer = new ProfileGrantMaterializer(this, this, metadata, this, new FakeTimeProvider(FixedNow));
        }

        public AccessProfile Profile(
            MaskingPolicyMode mode = MaskingPolicyMode.Default,
            string target = "sales.dbo.orders",
            IReadOnlyList<GrantRowScopeEntry>? rowScope = null) => new()
        {
            ProfileId = Guid.NewGuid().ToString("D"),
            Name = "analytics-base",
            MaskingMode = mode,
            TargetTables = [target],
            RowScope = rowScope ?? []
        };

        public Task<IReadOnlyList<GrantRef>> MaterializeAsync(AccessProfile profile, DateTimeOffset? validFrom = null)
        {
            var req = new ConsentRequest
            {
                Id = Guid.NewGuid(),
                TableId = Table.Table.Id,
                TableIdentifier = Table.Identifier,
                RequesterSid = Requester,
                RequestedGranteeType = GranteeType.User,
                RequestedGranteeRef = Requester.Value,
                BusinessJustification = "Profile validity window",
                RequestedValidTo = FixedNow.AddDays(20),
                RequestKind = ConsentRequestKind.ProfileAssignment,
                ProfileId = Guid.Parse(profile.ProfileId),
                Status = "APPROVED"
            };
            var tx = NullFake.Create<IGovernanceTransaction>((m, _) =>
                m.Name == "get_" + nameof(IGovernanceTransaction.Transaction) ? new DummyTransaction() : NullFake.UseDefault);
            return Materializer.MaterializeProfileAsync(
                tx,
                new ApprovedPermission(req, Owner, ApproverCapacity.Governance, false, FixedNow, validFrom ?? FixedNow, FixedNow.AddDays(20)),
                profile);
        }

        public Task PersistDataGrantExtrasAsync(IGovernanceTransaction transaction, Consent consent, CancellationToken ct = default)
        {
            PersistedExtras.Add(consent);
            return Task.CompletedTask;
        }

        public Task<GrantRecord> InsertAndGrantAsync(DbTransaction transaction, Consent consent, GrantRecordInput input, CancellationToken ct = default)
        {
            LastGrantInput = input;
            Inserted.Add(consent);
            return Task.FromResult(new GrantRecord(
1, Guid.NewGuid(), GrantRecordType.Issued, consent.Id, input.RequestId,
                consent.GrantSource, consent.ProfileAssignmentId, input.GranteeType ?? "User",
                input.GranteeRef ?? Requester.Value, input.ObjectId ?? Table.Identifier.ToString(),
                input.ScopeJson, input.ValidFrom, input.ValidUntil, input.RequestedBy, input.DecisionJson,
                input.DecidedAt, input.DecidedAt, GrantRecordChain.GenesisHash));
        }

        public Task<GrantRecord> GrantAsync(DbTransaction transaction, Consent consent, GrantRecordInput input, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<GrantRecord> RevokeAsync(DbTransaction transaction, Consent consent, GrantRecordInput input, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<GrantRecord> RecordRejectionAsync(DbTransaction transaction, GrantRecordInput input, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<GrantRecord> RecordExpiryAsync(DbTransaction transaction, Consent? consent, GrantRecordInput input, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<IProfileAssignmentTransaction> BeginTransactionAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task UpsertAssignmentItemsAsync(DbTransaction? transaction, IReadOnlyList<ProfileAssignmentItemRow> items, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ProfileAssignmentItemRow>> GetAssignmentItemsAsync(DbTransaction? transaction, Guid requestId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ProfileAssignmentItemRow>>([]);
        public Task<int> DecideAssignmentItemsAsync(DbTransaction transaction, Guid requestId, IReadOnlyCollection<string> targetOwnerSids, string decision, string decidedBy, DateTimeOffset decidedAt, bool decideAllPending, CancellationToken ct = default) => Task.FromResult(0);
        public Task<IReadOnlyList<Consent>> GetConsentsByProfileAssignmentAsync(DbTransaction? transaction, Guid profileAssignmentId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<Consent?> GetConsentByIdInTransactionAsync(DbTransaction transaction, Guid consentId, CancellationToken ct = default) => Task.FromResult<Consent?>(null);
        public Task<bool> MarkConsentRevokedInTransactionAsync(DbTransaction transaction, Guid consentId, Sid actorSid, string reason, DateTimeOffset now, CancellationToken ct = default) => Task.FromResult(true);
        public Task AppendGrantRevokedEventsInTransactionAsync(DbTransaction transaction, IReadOnlyList<RevokedProfileGrant> revokedGrants, DateTimeOffset occurredAt, CancellationToken ct = default) => Task.CompletedTask;
        public Task AddApprovingOwnersInTransactionAsync(DbTransaction transaction, Consent consent, IReadOnlyCollection<string> ownerSids, CancellationToken ct = default) => Task.CompletedTask;
        public List<TableIdentifier> EpochBumps { get; } = [];
        public Task IncrementTableEpochInTransactionAsync(DbTransaction transaction, TableIdentifier table, CancellationToken ct = default)
        {
            EpochBumps.Add(table);
            return Task.CompletedTask;
        }
        public Task RecordAuditInTransactionAsync(DbTransaction transaction, AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task ApplyRequestStepAndStatusInTransactionAsync(DbTransaction transaction, ConsentRequest req, string? newStatus, Sid approverSid, string stepDecision, string? reason, DateTimeOffset decidedAt, CancellationToken ct = default) => Task.CompletedTask;
        public Task InvalidateTablesAfterCommitAsync(IReadOnlyCollection<TableIdentifier> tables, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class DummyTransaction : DbTransaction
    {
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
        protected override DbConnection? DbConnection => null;
        public override void Commit() { }
        public override void Rollback() { }
    }
}
