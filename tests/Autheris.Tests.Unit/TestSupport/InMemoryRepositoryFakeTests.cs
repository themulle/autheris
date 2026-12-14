using Shouldly;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;

namespace Autheris.Tests.Unit.TestSupport;

public sealed class InMemoryRepositoryFakeTests
{
    [Fact]
    public async Task Audit_fake_lists_newest_insertion_first_and_clamps_limit()
    {
        var repo = new InMemoryAuditLogRepository();
        await repo.RecordAuditEventAsync(new AuditLogEntry { EventType = "A" });
        await repo.RecordAuditEventAsync(new AuditLogEntry { EventType = "B" });

        var rows = await repo.GetAuditLogEntriesAsync(limit: 0);

        rows.Select(e => e.EventType).ShouldBe(["B"]);
    }
}
