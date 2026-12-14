namespace Autheris.Tests.Unit.Cdc;

using Autheris.Application.Streaming;
using Shouldly;
using Xunit;

public sealed class DebeziumEventIdTests
{
    private const string Body = """{"op":"c","source":{"schema":"public","table":"orders","name":"srv","ts_ms":1760000000000},"after":{"id":1,"region":"eu"}}""";

    [Fact]
    public void SameBody_YieldsSameEventId()
    {
        var a = DebeziumCdcParser.Parse(Body);
        var b = DebeziumCdcParser.Parse(Body);

        a.EventId.ShouldBe(b.EventId);
    }

    [Fact]
    public void SurroundingWhitespace_DoesNotChangeEventId() =>
        DebeziumCdcParser.Parse("  \n" + Body + "\n").EventId.ShouldBe(DebeziumCdcParser.Parse(Body).EventId);

    [Fact]
    public void DifferentBody_YieldsDifferentEventId() =>
        DebeziumCdcParser.Parse(Body.Replace("\"id\":1", "\"id\":2")).EventId
            .ShouldNotBe(DebeziumCdcParser.Parse(Body).EventId);

    [Fact]
    public void EventId_IsOpaquePrefixedHash()
    {
        var id = DebeziumCdcParser.Parse(Body).EventId;

        id.ShouldStartWith("dbz-");
        id.Length.ShouldBe(4 + 32);
        id.ShouldNotContain("orders");
    }
}
