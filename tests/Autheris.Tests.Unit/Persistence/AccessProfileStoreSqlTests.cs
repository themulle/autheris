using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

[Trait("Category", "Security")]
public sealed class AccessProfileStoreSqlTests
{
    [Fact]
    public void NewProfileItemSql_IsFixedText()
    {
        string[] reads = [AccessProfileStore.ItemsSelectSql, AccessProfileStore.LevelsSelectSql];
        string[] deletes = [AccessProfileStore.ItemsDeleteSql, AccessProfileStore.LevelsDeleteSql];
        string[] inserts = [AccessProfileStore.ItemInsertSql, AccessProfileStore.LevelInsertSql];

        foreach (var sql in reads)
        {
            sql.ShouldContain("WHERE profile_id IN ({0})");
        }

        foreach (var sql in deletes)
        {
            sql.ShouldEndWith("WHERE profile_id = @profileId");
        }

        foreach (var sql in inserts)
        {
            sql.ShouldContain("(profile_id,");
            sql.ShouldContain("VALUES (@profileId,");
        }

        // Fixed text: the only placeholder is the bound-parameter list of an IN clause; no value is ever concatenated.
        foreach (var sql in reads.Concat(deletes).Concat(inserts))
        {
            sql.ShouldNotContain("'");
            sql.ShouldNotContain("+");
            sql.ShouldNotContain("$");
        }
    }

    [Fact]
    public void Decide_Sql_IsConditionalOnPending_BothDialects()
    {
        // One text for both dialects: the transition only matches a still pending row of this profile and id.
        var sql = AccessProfileStore.DecideAssignmentSql;
        sql.ShouldContain("WHERE profile_id = @profileId AND assignment_id = @assignmentId AND status = 'PENDING'");
        sql.ShouldStartWith("UPDATE ACCESS_PROFILE_ASSIGNMENTS SET status = @status");
        sql.ShouldNotContain("+");
        sql.ShouldNotContain("$");
    }

    [Fact]
    public void ListPending_Sql_IsPendingOnlyAndBounded()
    {
        var pg = AccessProfileStore.ListPendingSql(new Autheris.Infrastructure.Persistence.Dialects.PostgreSqlGovernanceDialect("Host=unused"));
        var ss = AccessProfileStore.ListPendingSql(new Autheris.Infrastructure.Persistence.Dialects.SqlServerGovernanceDialect("Server=unused"));

        pg.ShouldEndWith("LIMIT @take");
        ss.ShouldStartWith("SELECT TOP (@take)");
        foreach (var sql in new[] { pg, ss })
        {
            sql.ShouldContain("WHERE a.status = 'PENDING'");
            sql.ShouldContain("ORDER BY a.assigned_at DESC, a.assignment_id");
            // masking mode is filtered in SQL (exactly one PII row at level 2 = Unmasked) so paging and HasMore count approvable rows only
            sql.ShouldContain("1 = (SELECT COUNT(*) FROM ACCESS_PROFILE_CLASSIFICATION_ACCESS c WHERE c.profile_id = a.profile_id)");
            sql.ShouldContain("c2.code = 'PII' AND c2.access_level = 2");
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ListPendingSql_AfterKey_KeepsStatusFilter_AndGroupsKeysetPredicate_BothDialects(bool sqlServer)
    {
        Autheris.Infrastructure.Persistence.Dialects.IGovernanceSqlDialect dialect = sqlServer
            ? new Autheris.Infrastructure.Persistence.Dialects.SqlServerGovernanceDialect("Server=unused")
            : new Autheris.Infrastructure.Persistence.Dialects.PostgreSqlGovernanceDialect("Host=unused");
        var sql = AccessProfileStore.ListPendingSql(dialect, afterKey: true);
        var plain = AccessProfileStore.ListPendingSql(dialect);

        const string group = " AND (a.assigned_at < @afterAt OR (a.assigned_at = @afterAt AND a.assignment_id > @afterId))";
        sql.ShouldContain("WHERE a.status = 'PENDING'");
        sql.ShouldContain(group);
        sql.IndexOf("a.status = 'PENDING'", StringComparison.Ordinal).ShouldBeLessThan(sql.IndexOf(group, StringComparison.Ordinal));
        sql.IndexOf(group, StringComparison.Ordinal).ShouldBeLessThan(sql.IndexOf("ORDER BY a.assigned_at DESC, a.assignment_id", StringComparison.Ordinal));
        plain.ShouldNotContain("@afterAt");
        plain.ShouldNotContain("@afterId");
        sql.ShouldNotContain("+");
        sql.ShouldNotContain("$");
    }
}
