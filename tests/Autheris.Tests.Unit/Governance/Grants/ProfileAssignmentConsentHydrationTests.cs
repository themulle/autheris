namespace Autheris.Tests.Unit.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Data;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests.ProfileAssignments;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Security;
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
/// #2011 M-1: the profile-assignment store hydrates the approving owners of pattern grants (with and without a caller transaction), so
/// a container owner who approved a pattern grant keeps the authority to revoke the profile assignment.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProfileAssignmentConsentHydrationTests
{
    private const string ApprovingOwner = "group:S-1-5-21-OWNER-2011";

    public static TheoryData<string, bool> DialectsAndTransaction() => new()
    {
        { "PostgreSql", false },
        { "PostgreSql", true },
        { "SqlServer", false },
        { "SqlServer", true },
    };

    [Theory]
    [MemberData(nameof(DialectsAndTransaction))]
    public async Task Profile_assignment_consents_carry_the_approving_owners_of_pattern_grants(string dialect, bool inTransaction)
    {
        var (grants, conn) = await LoadPatternGrantAsync(dialect, inTransaction);

        grants.Count.ShouldBe(1);
        grants[0].IsPatternGrant.ShouldBeTrue();
        grants[0].ApprovingOwners.ShouldBe([ApprovingOwner]);
        conn.Commands.ShouldContain(c => c.CommandText.Contains("CONSENT_APPROVING_OWNERS", StringComparison.Ordinal));
    }

    [Theory]
    [MemberData(nameof(DialectsAndTransaction))]
    public async Task Container_owner_who_approved_a_pattern_grant_may_revoke_the_profile_assignment(string dialect, bool inTransaction)
    {
        var (grants, _) = await LoadPatternGrantAsync(dialect, inTransaction);
        var owner = OwnerContext();

        var capacity = await Authority().EvaluateProfileAssignmentAsync(owner, request: null, grants);

        capacity.ShouldBe(GrantRevokeCapacity.ContainerOwner);
    }

    private static async Task<(IReadOnlyList<Consent> Grants, RecordingDbConnection Conn)> LoadPatternGrantAsync(string dialect, bool inTransaction)
    {
        var conn = DialectKit.Of(dialect).NewConnection();
        await using var repo = CreateRepo(dialect, conn);
        IProfileAssignmentStore store = new GovernanceProfileAssignmentStore(repo);
        var assignmentId = Guid.NewGuid();
        var consentId = Guid.NewGuid();
        conn.EnqueueReader(PatternConsentRow(consentId, assignmentId));
        for (var i = 0; i < 4; i++)
        {
            conn.EnqueueReader(new DataTable());
        }

        conn.EnqueueReader(OwnerRows(ApprovingOwner));

        if (!inTransaction)
        {
            return (await store.GetConsentsByProfileAssignmentAsync(null, assignmentId), conn);
        }

        await using var tx = await conn.BeginTransactionAsync();
        return (await store.GetConsentsByProfileAssignmentAsync(tx, assignmentId), conn);
    }

    private static DataTable PatternConsentRow(Guid consentId, Guid assignmentId)
    {
        var table = new DataTable();
        string[] names =
        [
            "id", "table_id", "consent_request_id", "effect", "grantee_type", "grantee_sid", "valid_from", "valid_to", "is_revoked",
            "renewal_count", "grant_source", "grant_record_seq", "profile_assignment_id", "expiry_notice_stage", "source_name",
            "schema_name", "table_name", "object_pattern", "data_source", "column_set_mode", "workflow_mode", "profile_item_no",
            "grant_kind", "approver_capacity", "self_grant", "target_columns",
        ];
        foreach (var name in names)
        {
            table.Columns.Add(name, name is "is_revoked" or "renewal_count" ? typeof(int) : typeof(string));
        }

        var row = table.NewRow();
        foreach (DataColumn column in table.Columns)
        {
            row[column] = DBNull.Value;
        }

        row["id"] = consentId.ToString("D");
        row["effect"] = "ALLOW";
        row["grantee_type"] = "USER";
        row["grantee_sid"] = "user:alice";
        row["is_revoked"] = 0;
        row["renewal_count"] = 0;
        row["profile_assignment_id"] = assignmentId.ToString("D");
        row["object_pattern"] = "sales.dbo.*";
        row["data_source"] = "sales";
        table.Rows.Add(row);
        return table;
    }

    private static DataTable OwnerRows(params string[] owners)
    {
        var table = new DataTable();
        table.Columns.Add("owner_sid", typeof(string));
        foreach (var owner in owners)
        {
            table.Rows.Add(owner);
        }

        return table;
    }

    private static SecurityPrincipalContext OwnerContext() => new()
    {
        UserSid = new Sid("user:owner"),
        GroupSids = new HashSet<Sid> { new(ApprovingOwner) },
        GroupResolutionStatus = GroupResolutionStatus.Complete,
        Roles = new HashSet<string>(),
        AuthenticationScheme = "Bearer",
        Principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "user:owner")], "Bearer")),
    };

    private static GrantRevokeAuthority Authority()
    {
        var domainRepo = NullFake.Create<IGovernanceDomainRepository>();
        var caps = new GovernanceCapabilities(domainRepository: domainRepo);
        return new GrantRevokeAuthority(new ApproverResolver(domainRepo), new ApproverEligibility(caps), caps);
    }

    private static GovernanceRepository CreateRepo(string dialect, RecordingDbConnection conn)
    {
        conn.ScalarResult = 1;
        IGovernanceSqlDialect sqlDialect = dialect == "SqlServer"
            ? new SqlServerGovernanceDialect(() => conn)
            : new PostgreSqlGovernanceDialect(() => conn);
        return new GovernanceRepository(
            sqlDialect,
            options: Options.Create(new GatewayOptions()),
            logger: NullLogger<GovernanceRepository>.Instance,
            auditRecorder: (_, _, _) => Task.CompletedTask,
            auditAnchorStore: new InMemoryAuditChainAnchorStore(),
            grantWriter: NullFake.Create<IGrantWriter>());
    }
}
