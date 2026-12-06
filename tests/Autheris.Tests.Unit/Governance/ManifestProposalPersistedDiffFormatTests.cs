namespace Autheris.Tests.Unit.Governance;

using System;
using Autheris.Application.Governance.Declarative;
using Autheris.Application.Governance.Services;
using Shouldly;
using Xunit;

/// <summary>The persisted manifest diff keeps its PascalCase action spelling regardless of the HTTP enum casing.</summary>
public sealed class ManifestProposalPersistedDiffFormatTests
{
    // SEC-1627-6
    [Trait("Category", "Security")]
    [Fact]
    public void SerializedDiff_KeepsPascalCaseAction()
    {
        var diff = new[]
        {
            new DeclarativeDiffEntry(DeclarativeDiffAction.Add, "User", "alice", "sales.orders", "Allow", null, null),
            new DeclarativeDiffEntry(DeclarativeDiffAction.Replace, null, "bob", "sales.orders", null, null, null)
        };

        var json = ManifestProposalService.SerializeDiff(diff);

        json.ShouldContain("\"action\":\"Add\"");
        json.ShouldContain("\"action\":\"Replace\"");
    }
}
