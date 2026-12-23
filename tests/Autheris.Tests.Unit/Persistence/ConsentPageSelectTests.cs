using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

public sealed class ConsentPageSelectTests
{
    [Fact]
    public void ConsentPage_SelectsTheRevokeReason()
    {
        // The owner grant repair tells an ownership change from a revocation on purpose by this value.
        GovernanceRepository.SelectConsentPagePrefix.ShouldContain("c.revoke_reason");
    }
}
