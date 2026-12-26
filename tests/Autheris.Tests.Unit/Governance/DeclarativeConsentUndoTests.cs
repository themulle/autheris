namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Shouldly;
using Xunit;

/// <summary>Undoing a declarative apply leaves the grants and denies as they were before it, not only without the new ones.</summary>
[Trait("Category", "Security")]
public sealed class DeclarativeConsentUndoTests
{
    private static readonly TableIdentifier Orders = new("default", "sales", "orders");
    private static readonly Sid Grantee = new("S-1-5-21-1-2-3-1001");
    private static readonly Guid ColumnId = Guid.NewGuid();
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly ClaimsPrincipal Caller = new(new ClaimsIdentity([new Claim(ClaimTypes.Role, "GovernanceAdmin"), new Claim(ClaimTypes.PrimarySid, "S-1-5-21-9001")], "test"));

    private static (DeclarativeConsentApplyService Service, InMemoryConsentRepository Consents) Create(params Consent[] seed)
    {
        var tables = new InMemoryTableMetadataRepository();
        tables.Add(new TableMetadata
        {
            Identifier = Orders,
            Table = new Table { Id = Guid.NewGuid(), SourceName = Orders.Domain, SchemaName = Orders.Schema, TableName = Orders.TableName, DisplayName = Orders.TableName, IsActive = true },
            Columns = [new TableColumn { Id = ColumnId, ColumnName = "id", DataType = "integer" }]
        });
        var consents = new InMemoryConsentRepository(seed);
        return (new DeclarativeConsentApplyService(tables, consents, new NullAuditLogRepository(), roleEvaluator: new GatewayRoleEvaluator()), consents);
    }

    private static Consent Existing(ConsentEffect effect, DateTimeOffset validTo) => new()
    {
        TableId = Guid.NewGuid(),
        TableIdentifier = Orders,
        Effect = effect,
        GranteeType = GranteeType.User,
        GranteeSid = Grantee,
        ValidFrom = Now.AddDays(-10),
        ValidTo = validTo,
        ConsentRequestId = effect == ConsentEffect.Allow ? Guid.NewGuid() : null,
        RenewalCount = 2,
        Description = "approved in the workflow",
        GrantSource = effect == ConsentEffect.Allow ? ConsentGrantSource.ConsentRequest : ConsentGrantSource.Declarative,
        ColumnRules = [new ConsentColumnRule { TableColumnId = ColumnId, ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear, Origin = ColumnRuleOrigin.Snapshot }],
        RowFilters = [new ConsentRowFilter { TableColumnId = ColumnId, ColumnName = "id", Operator = "EQ", ValueType = "int", ValueJson = "[7]" }]
    };

    private static async Task<DeclarativeApplyResult> ApplyAsync(DeclarativeConsentApplyService service, string effect, DateTimeOffset validUntil)
    {
        IDeclarativeManifestPlanner planner = service;
        var manifest = new DeclarativeConsentManifest("1", [new DeclarativeConsentPolicy(Orders.Domain, Orders.Schema, Orders.TableName, "User", Grantee.Value, effect, Description: "declared in Git", ValidUntil: validUntil)]);
        var plan = await planner.ValidateAndDiffAsync(Caller, manifest);
        return await planner.ApplyAsync(plan, Caller);
    }

    private static async Task<IReadOnlyList<Consent>> ActiveAsync(InMemoryConsentRepository consents) =>
        await consents.GetActiveConsentsForSubjectsAsync([Grantee], Orders, DateTimeOffset.UtcNow);

    [Theory]
    [InlineData(ConsentEffect.Deny, "Deny")]
    [InlineData(ConsentEffect.Allow, "Allow")]
    public async Task Undo_PutsTheReplacedConsentBackWithItsContent(ConsentEffect effect, string declared)
    {
        var before = Existing(effect, Now.AddDays(60));
        var (service, consents) = Create(before);
        var applied = await ApplyAsync(service, declared, Now.AddDays(5));
        (await ActiveAsync(consents)).ShouldHaveSingleItem().Id.ShouldBe(applied.CreatedConsentIds!.Single());

        (await service.UndoAsync(applied, Caller)).ShouldBe(0);

        var after = (await ActiveAsync(consents)).ShouldHaveSingleItem();
        after.Id.ShouldNotBe(before.Id, "the revoked row stays as history");
        (after.Effect, after.ValidFrom, after.ValidTo, after.GrantSource, after.RenewalCount, after.Description)
            .ShouldBe((before.Effect, before.ValidFrom, before.ValidTo, before.GrantSource, before.RenewalCount, before.Description));
        var rule = after.ColumnRules.ShouldHaveSingleItem();
        (rule.ColumnName, rule.AccessLevel, rule.Origin).ShouldBe(("id", ColumnAccessLevel.Clear, ColumnRuleOrigin.Snapshot));
        (rule.Id == before.ColumnRules[0].Id, rule.ConsentId).ShouldBe((false, after.Id));
        after.RowFilters.ShouldHaveSingleItem().ValueJson.ShouldBe("[7]");
        var entry = consents.AuditEntries.Single(e => e.Decision == "RESTORED");
        foreach (var id in new[] { after.Id, before.Id, applied.CreatedConsentIds!.Single() })
        {
            entry.DetailsJson!.ShouldContain(id.ToString());
        }

        entry.DetailsJson!.ShouldContain($"\"ConsentRequestId\":{(before.ConsentRequestId is { } request ? $"\"{request}\"" : "null")}");
    }

    [Fact]
    public async Task Undo_OfANewConsent_OnlyRevokesIt()
    {
        var (service, consents) = Create();
        var applied = await ApplyAsync(service, "Allow", Now.AddDays(5));

        (await service.UndoAsync(applied, Caller)).ShouldBe(0);

        (await ActiveAsync(consents)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Undo_DoesNotOverrideARevocationThatCameInBetween()
    {
        var (service, consents) = Create(Existing(ConsentEffect.Allow, Now.AddDays(60)));
        var applied = await ApplyAsync(service, "Allow", Now.AddDays(5));
        await consents.ReplaceConsentsAsync([applied.CreatedConsentIds!.Single()], [], new Sid("S-1-5-21-9002"), "revoked by the owner", ConsentRevocationAuthority.FromPrincipal(Caller));

        (await service.UndoAsync(applied, Caller)).ShouldBe(0);

        (await ActiveAsync(consents)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Undo_DoesNotOverrideARevocationThatComesAfterItsCheck()
    {
        var (service, consents) = Create(Existing(ConsentEffect.Allow, Now.AddDays(60)));
        var applied = await ApplyAsync(service, "Allow", Now.AddDays(5));
        consents.BeforeReplace = () =>
        {
            consents.BeforeReplace = null;
            consents.ReplaceConsentsAsync([applied.CreatedConsentIds!.Single()], [], new Sid("S-1-5-21-9002"), "revoked by the owner", ConsentRevocationAuthority.FromPrincipal(Caller)).GetAwaiter().GetResult();
        };

        (await service.UndoAsync(applied, Caller)).ShouldBe(0);

        (await ActiveAsync(consents)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Undo_OfTwoConsentsThatReplacedTheSameOne_RestoresItOnce()
    {
        var before = Existing(ConsentEffect.Allow, Now.AddDays(60));
        var (service, consents) = Create(before);
        var applied = await ApplyAsync(service, "Allow", Now.AddDays(5));
        var second = Existing(ConsentEffect.Allow, Now.AddDays(5));
        consents.Add(second);
        var both = applied with
        {
            CreatedConsentIds = [applied.CreatedConsentIds!.Single(), second.Id],
            ReplacedConsentIds = new Dictionary<Guid, IReadOnlyList<Guid>> { [applied.CreatedConsentIds!.Single()] = [before.Id], [second.Id] = [before.Id] }
        };

        (await service.UndoAsync(both, Caller)).ShouldBe(0);

        (await ActiveAsync(consents)).ShouldHaveSingleItem();
    }

    [Fact]
    public async Task Undo_ThatFails_IsCountedAndLeavesTheAppliedState()
    {
        var (service, consents) = Create(Existing(ConsentEffect.Deny, Now.AddDays(60)));
        var applied = await ApplyAsync(service, "Deny", Now.AddDays(5));
        consents.FailReplace = new InvalidOperationException("store unavailable");

        (await service.UndoAsync(applied, Caller)).ShouldBe(1);

        (await ActiveAsync(consents)).ShouldHaveSingleItem().Id.ShouldBe(applied.CreatedConsentIds!.Single());
    }
}
