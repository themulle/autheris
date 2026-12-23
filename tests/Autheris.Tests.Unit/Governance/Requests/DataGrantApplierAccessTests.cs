using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Grants;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Requests;

/// <summary>
/// An approved data request opens exactly what was requested: the consent the applier stores is resolved with
/// <see cref="ConsentResolutionService.ResolveAccess(Sid, IReadOnlySet{Sid}, IReadOnlySet{string}, TableIdentifier, IReadOnlyList{Consent}, DatabaseDialect, IReadOnlySet{Sid}?, IReadOnlySet{string}?, TableMetadata?, DateTimeOffset?)"/>.
/// </summary>
[Trait("Category", "Security")]
public sealed class DataGrantApplierAccessTests
{
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-22T12:00:00Z");
    private static readonly Sid Alice = new("user:alice");

    private static readonly Guid TableId = Guid.NewGuid();
    private static readonly TableColumn Id = Column("id");
    private static readonly TableColumn Email = Column("email");
    private static readonly TableColumn Amount = Column("amount");
    private static readonly TableColumn Ssn = Column("ssn");

    private static TableColumn Column(string name) => new() { Id = Guid.NewGuid(), TableId = TableId, ColumnName = name, DataType = "VARCHAR" };

    private static TableMetadata Metadata(params TableColumn[] extra) => new()
    {
        Identifier = Orders,
        Table = new Table { Id = TableId, SourceName = "sales", SchemaName = "dbo", TableName = "orders", IsActive = true },
        Columns = [Id, Email, Amount, Ssn, .. extra],
        ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["ssn"] = new() { TableColumnId = Ssn.Id } }
    };

    private static ConsentRequest Request(IReadOnlyList<string>? targetColumns, IReadOnlyList<WriteRule>? writeRules = null, bool includeRead = true) => new()
    {
        Id = Guid.NewGuid(),
        TableId = TableId,
        TableIdentifier = Orders,
        RequesterSid = Alice,
        RequestedGranteeType = GranteeType.User,
        RequestedGranteeRef = Alice.Value,
        BusinessJustification = "Access request.",
        RequestKind = ConsentRequestKind.Data,
        GrantKind = PermissionGrantKind.Data,
        TargetColumns = targetColumns,
        RequestedWriteRules = writeRules ?? [],
        IncludeReadAccess = includeRead
    };

    private static WriteRule Rule(WriteOperation op) => new(Guid.NewGuid(), op, ["email", "amount"], WriteRowScope.OwnRows, null, 10);

    private static async Task<Consent> ApproveAsync(ConsentRequest request, IClassificationRepository? classifications = null)
    {
        Consent? persisted = null;
        var writer = NullFake.Create<IGrantWriter>((m, args) =>
        {
            if (m.Name != nameof(IGrantWriter.InsertAndGrantAsync))
            {
                return NullFake.UseDefault;
            }

            var c = (Consent)args![1]!;
            persisted = c;
            return Task.FromResult(new GrantRecord(
                7, Guid.NewGuid(), GrantRecordType.Issued, c.Id, c.ConsentRequestId, c.GrantSource, null, "User", Alice.Value,
                Orders.ToString(), "{}", c.ValidFrom, c.ValidTo, Alice.Value, "{}", Now, Now, GrantRecordChain.GenesisHash));
        });
        var metadata = Metadata();
        var metaRepo = NullFake.Create<ITableMetadataRepository>((m, _) =>
            m.Name == nameof(ITableMetadataRepository.GetTableMetadataAsync) ? Task.FromResult<TableMetadata?>(metadata) : NullFake.UseDefault);
        var applier = new DataGrantApplier(
            writer, Autheris.Tests.Common.Fakes.InertDependency.Of<IConsentExtrasWriter>(), classifications ?? Autheris.Tests.Common.Fakes.InertDependency.Of<IClassificationRepository>(), metaRepo);

        using var rawTx = new DummyDbTransaction();
        var tx = NullFake.Create<IGovernanceTransaction>((m, _) =>
            m.Name == "get_" + nameof(IGovernanceTransaction.Transaction) ? rawTx : NullFake.UseDefault);
        await applier.ApplyAsync(
            tx, new ApprovedPermission(request, new Sid("user:owner"), ApproverCapacity.DataOwner, SelfGrant: false, Now, Now, Now.AddDays(30)));
        return persisted!;
    }

    private static TableAccessDecision Resolve(Consent consent, TableMetadata metadata) =>
        new ConsentResolutionService().ResolveAccess(
            Alice, new HashSet<Sid>(), new HashSet<string>(), Orders, [consent], DatabaseDialect.PostgreSql,
            allUserSids: null, callerScopes: null, metadata, nowUtc: Now.AddDays(1));

    private static ColumnAccessLevel Level(TableAccessDecision d, string column) =>
        d.ColumnAccess.TryGetValue(column, out var level) ? level : ColumnAccessLevel.Deny;

    [Fact]
    public async Task Column_scoped_grant_opens_exactly_the_requested_columns()
    {
        var consent = await ApproveAsync(Request(["email", "ssn"]));

        var decision = Resolve(consent, Metadata());

        decision.IsAllowed.ShouldBeTrue();
        Level(decision, "email").ShouldBe(ColumnAccessLevel.Clear);
        Level(decision, "ssn").ShouldBe(ColumnAccessLevel.Mask);
        Level(decision, "amount").ShouldBe(ColumnAccessLevel.Deny);
        Level(decision, "id").ShouldBe(ColumnAccessLevel.Deny);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Grant_masks_a_column_that_only_a_local_mask_override_protects(bool readAndWrite)
    {
        var amountId = Amount.Id.ToString();
        var classifications = NullFake.Create<IClassificationRepository>((m, _) => m.Name switch
        {
            nameof(IClassificationRepository.GetColumnMaskOverridesBatchAsync) =>
                Task.FromResult<IReadOnlyDictionary<string, IReadOnlyList<ColumnMaskOverride>>>(
                    new Dictionary<string, IReadOnlyList<ColumnMaskOverride>>
                    {
                        [amountId] = [new ColumnMaskOverride { Scope = ClassificationScopes.Local, TableColumnId = amountId, Code = null, MaskFunction = MaskFunction.Redact }]
                    }),
            nameof(IClassificationRepository.GetColumnClassificationsBatchAsync) =>
                Task.FromResult<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>>(
                    new Dictionary<string, IReadOnlyList<ColumnClassification>>()),
            _ => NullFake.UseDefault
        });
        var request = readAndWrite ? Request(null, [Rule(WriteOperation.Update)]) : Request(["email", "amount"]);

        var decision = Resolve(await ApproveAsync(request, classifications), Metadata());

        decision.IsAllowed.ShouldBeTrue();
        Level(decision, "email").ShouldBe(ColumnAccessLevel.Clear);
        Level(decision, "amount").ShouldBe(ColumnAccessLevel.Mask);
    }

    [Fact]
    public async Task Column_scoped_grant_keeps_columns_added_later_denied()
    {
        var consent = await ApproveAsync(Request(["email"]));

        var decision = Resolve(consent, Metadata(Column("added_later")));

        decision.IsAllowed.ShouldBeTrue();
        Level(decision, "email").ShouldBe(ColumnAccessLevel.Clear);
        Level(decision, "added_later").ShouldBe(ColumnAccessLevel.Deny);
    }

    [Fact]
    public async Task Request_naming_every_column_keeps_columns_added_later_denied_and_protected_columns_masked()
    {
        var consent = await ApproveAsync(Request(["id", "email", "amount", "ssn"]));

        var decision = Resolve(consent, Metadata(Column("added_later")));

        decision.IsAllowed.ShouldBeTrue();
        Level(decision, "amount").ShouldBe(ColumnAccessLevel.Clear);
        Level(decision, "ssn").ShouldBe(ColumnAccessLevel.Mask);
        Level(decision, "added_later").ShouldBe(ColumnAccessLevel.Deny);
    }

    [Fact]
    public async Task Read_and_write_approval_grants_read_and_keeps_the_write_rules()
    {
        var rules = new[] { Rule(WriteOperation.Insert), Rule(WriteOperation.Update) };
        var consent = await ApproveAsync(Request(null, rules));

        consent.WriteRules.ShouldBe(rules);
        var decision = Resolve(consent, Metadata());

        decision.IsAllowed.ShouldBeTrue();
        Level(decision, "email").ShouldBe(ColumnAccessLevel.Clear);
        Level(decision, "amount").ShouldBe(ColumnAccessLevel.Clear);
        Level(decision, "ssn").ShouldBe(ColumnAccessLevel.Mask);
    }

    [Fact]
    public async Task Read_and_write_approval_with_target_columns_reads_only_those_columns()
    {
        var consent = await ApproveAsync(Request(["email"], [Rule(WriteOperation.Update)]));

        var decision = Resolve(consent, Metadata());

        decision.IsAllowed.ShouldBeTrue();
        Level(decision, "email").ShouldBe(ColumnAccessLevel.Clear);
        Level(decision, "amount").ShouldBe(ColumnAccessLevel.Deny);
    }

    [Fact]
    public async Task Write_only_approval_grants_no_read_access()
    {
        var consent = await ApproveAsync(Request(["email"], [Rule(WriteOperation.Insert)], includeRead: false));

        consent.ColumnRules.ShouldBeEmpty();
        Resolve(consent, Metadata()).IsAllowed.ShouldBeFalse();
    }

    private sealed class DummyDbTransaction : DbTransaction
    {
        public override System.Data.IsolationLevel IsolationLevel => System.Data.IsolationLevel.ReadCommitted;
        protected override DbConnection? DbConnection => null;
        public override void Commit() { }
        public override void Rollback() { }
    }
}
