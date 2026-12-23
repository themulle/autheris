namespace Autheris.Tests.Unit.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Data;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Security;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Persistence.DialectSql;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// A grantee may give up access that was given to them but never lift a restriction directed at them: the grant revoke authority
/// (single grant and profile assignment) and the repository revoke transaction share one rule.
/// </summary>
[Trait("Category", "Security")]
public sealed class GranteeRevocationRuleTests
{
    private const string Alice = "user:alice";
    private static readonly TableIdentifier Table = new("hr", "dbo", "salaries");

    public static TheoryData<string> RestrictionShapes() => new() { "table", "column", "row", "pattern" };

    [Theory]
    [MemberData(nameof(RestrictionShapes))]
    public async Task Grantee_cannot_revoke_a_deny_consent_directed_at_them(string shape)
    {
        var deny = Consent(ConsentEffect.Deny, shape);

        (await Authority().EvaluateAsync(Caller(Alice), deny)).ShouldBeNull();
        (await Authority().AuthorizeAsync(Caller(Alice), deny)).ShouldBeNull();
    }

    [Theory]
    [MemberData(nameof(RestrictionShapes))]
    public async Task Grantee_can_still_give_up_an_allow_consent_also_when_it_carries_restrictions(string shape)
    {
        var allow = Consent(ConsentEffect.Allow, shape);

        (await Authority().EvaluateAsync(Caller(Alice), allow)).ShouldBe(GrantRevokeCapacity.Grantee);
    }

    [Fact]
    public async Task Governance_can_still_revoke_a_deny_consent()
    {
        var deny = Consent(ConsentEffect.Deny, "table");

        (await Authority().EvaluateAsync(Caller("user:gov", roles: ["GovernanceAdmin"]), deny)).ShouldBe(GrantRevokeCapacity.Governance);
    }

    [Fact]
    public async Task Profile_assignment_with_any_deny_cannot_be_revoked_by_the_grantee()
    {
        var allow = Consent(ConsentEffect.Allow, "table");
        var deny = Consent(ConsentEffect.Deny, "column");

        (await Authority().EvaluateProfileAssignmentAsync(Caller(Alice), null, [allow, allow])).ShouldBe(GrantRevokeCapacity.Grantee);
        (await Authority().EvaluateProfileAssignmentAsync(Caller(Alice), null, [allow, deny])).ShouldBeNull();
        (await Authority().EvaluateProfileAssignmentAsync(Caller(Alice), null, [deny])).ShouldBeNull();
        (await Authority().EvaluateProfileAssignmentAsync(Caller("user:gov", roles: ["GovernanceAdmin"]), null, [allow, deny]))
            .ShouldBe(GrantRevokeCapacity.Governance);
    }

    [Theory]
    [InlineData("DENY", "table", true)]
    [InlineData("ALLOW", "table", false)]
    [InlineData("garbage", "table", true)]
    public async Task Repository_refuses_a_grantee_revoke_of_a_deny_and_of_an_unreadable_effect(string effect, string _, bool forbidden)
    {
        var conn = DialectKit.Of("PostgreSql").NewConnection();
        await using var repo = CreateRepo(conn);
        conn.EnqueueReader(RevokeTargetRow(effect));

        var act = () => repo.RevokeConsentAsync(Guid.NewGuid(), new Sid(Alice), "no longer needed", ConsentRevocationAuthority.FromPrincipal(null));

        if (forbidden)
        {
            await Should.ThrowAsync<ConsentRevocationForbiddenException>(act);
        }
        else
        {
            var ex = await Record.ExceptionAsync(act);
            ex.ShouldNotBeOfType<ConsentRevocationForbiddenException>();
        }
    }

    [Fact]
    public async Task Repository_revoke_with_verified_governance_authority_still_works_for_a_deny()
    {
        var conn = DialectKit.Of("PostgreSql").NewConnection();
        await using var repo = CreateRepo(conn);
        conn.EnqueueReader(RevokeTargetRow("DENY"));

        var ex = await Record.ExceptionAsync(() => repo.RevokeConsentAsync(
            Guid.NewGuid(), new Sid("user:gov"), "policy change", ConsentRevocationAuthority.ForVerifiedRevocation("Governance")));

        ex.ShouldNotBeOfType<ConsentRevocationForbiddenException>();
    }

    private static Consent Consent(ConsentEffect effect, string shape)
    {
        var consent = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = shape == "pattern" ? default : Table,
            ObjectPattern = shape == "pattern" ? "hr.dbo.*" : null,
            DataSource = shape == "pattern" ? "hr" : null,
            Effect = effect,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(Alice),
            GrantKind = PermissionGrantKind.Data,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(5)
        };
        if (shape == "column")
        {
            consent.ColumnRules = [new ConsentColumnRule { ColumnName = "salary", AccessLevel = ColumnAccessLevel.Deny }];
        }
        else if (shape == "row")
        {
            consent.RowFilters = [new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueJson = "\"EU\"", ValueType = "string" }];
        }

        return consent;
    }

    private static DataTable RevokeTargetRow(string effect)
    {
        var table = new DataTable();
        string[] names =
        [
            "source_name", "schema_name", "table_name", "grantee_type", "grantee_sid", "is_revoked", "grant_source", "consent_request_id",
            "profile_assignment_id", "valid_from", "valid_to", "table_id", "effect", "object_pattern", "data_source"
        ];
        foreach (var name in names)
        {
            table.Columns.Add(name, name == "is_revoked" ? typeof(int) : typeof(string));
        }

        var row = table.NewRow();
        foreach (DataColumn column in table.Columns)
        {
            row[column] = DBNull.Value;
        }

        row["source_name"] = "hr";
        row["schema_name"] = "dbo";
        row["table_name"] = "salaries";
        row["grantee_type"] = "USER";
        row["grantee_sid"] = Alice;
        row["is_revoked"] = 0;
        row["grant_source"] = "DECLARATIVE";
        row["effect"] = effect;
        table.Rows.Add(row);
        return table;
    }

    private static SecurityPrincipalContext Caller(string sid, string[]? roles = null) => new()
    {
        UserSid = new Sid(sid),
        GroupSids = new HashSet<Sid>(),
        GroupResolutionStatus = GroupResolutionStatus.Complete,
        Roles = new HashSet<string>(roles ?? []),
        AuthenticationScheme = "Bearer",
        Principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, sid), .. (roles ?? []).Select(r => new Claim(ClaimTypes.Role, r))], "Bearer")),
    };

    private static GrantRevokeAuthority Authority()
    {
        var domainRepo = NullFake.Create<IGovernanceDomainRepository>();
        var caps = new GovernanceCapabilities(domainRepository: domainRepo);
        return new GrantRevokeAuthority(new ApproverResolver(domainRepo), new ApproverEligibility(caps), caps);
    }

    private static GovernanceRepository CreateRepo(RecordingDbConnection conn)
    {
        conn.ScalarResult = 1;
        return new GovernanceRepository(
            new PostgreSqlGovernanceDialect(() => conn),
            options: Options.Create(new GatewayOptions()),
            logger: NullLogger<GovernanceRepository>.Instance,
            auditRecorder: (_, _, _) => Task.CompletedTask,
            auditAnchorStore: new InMemoryAuditChainAnchorStore(),
            grantWriter: NullFake.Create<IGrantWriter>());
    }
}
