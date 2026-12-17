using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Issue #1855: inside the governance store, an audit entry of a business transaction is enlisted (<c>EnlistAuditEventAsync</c>) and
/// appended at the commit, so the audit chain lock is the last lock of every transaction and its holder never waits for another lock.
/// An immediate in-transaction append (<c>RecordAuditEventAsync(entry, tx)</c>) would take the chain lock before later row locks
/// and could deadlock against a deferred transaction, and a direct <c>CommitAsync</c> would skip the append.
/// </summary>
public class AuditChainLockOrderArchitectureTests
{
    private const string PersistenceDirectory = "src/Autheris.Infrastructure/Persistence";
    private const string AuditFile = "src/Autheris.Infrastructure/Persistence/GovernanceRepository.Audit.cs";

    private static readonly Regex ImmediateInTransactionAppend =
        new(@"RecordAuditEventAsync\(\s*[^;]*?,\s*(tx|transaction|existingTx|ownedTx)\s*[,)]", RegexOptions.Compiled);

    private static readonly Regex DirectCommit = new(@"\b\w*[tT]x\.CommitAsync\(", RegexOptions.Compiled);

    [Fact]
    public void Governance_store_transactions_enlist_audit_entries_instead_of_appending_them_immediately()
    {
        var offenders = RepositoryScan.EnumerateFiles(PersistenceDirectory, "*.cs")
            .Where(f => f != AuditFile && ImmediateInTransactionAppend.IsMatch(Code(f)))
            .ToList();

        offenders.ShouldBeEmpty("Use EnlistAuditEventAsync and commit through CommitTransactionAsync, so the audit chain lock stays the last lock.");
    }

    [Fact]
    public void Repository_files_that_enlist_audit_entries_commit_through_CommitTransactionAsync()
    {
        var offenders = RepositoryScan.EnumerateFiles(PersistenceDirectory, "GovernanceRepository.*.cs")
            .Where(f => Code(f) is var code && code.Contains("EnlistAuditEventAsync(", StringComparison.Ordinal) && DirectCommit.IsMatch(code))
            .ToList();

        offenders.ShouldBeEmpty("A transaction with enlisted audit entries must commit through CommitTransactionAsync (it appends them first).");
    }

    [Fact]
    public void The_scan_detects_an_immediate_append_and_a_direct_commit()
    {
        ImmediateInTransactionAppend.IsMatch("await RecordAuditEventAsync(entry, tx, ct).ConfigureAwait(false);").ShouldBeTrue();
        ImmediateInTransactionAppend.IsMatch("await RecordAuditEventAsync(entry, ct).ConfigureAwait(false);").ShouldBeFalse();
        DirectCommit.IsMatch("await tx.CommitAsync(ct).ConfigureAwait(false);").ShouldBeTrue();
        DirectCommit.IsMatch("await CommitTransactionAsync(tx, ct).ConfigureAwait(false);").ShouldBeFalse();
    }

    private static string Code(string relativePath) => string.Join('\n', RepositoryScan.CodeLines(RepositoryScan.ReadText(relativePath)));
}
