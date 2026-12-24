namespace Autheris.Tests.Unit.Cdc;

using System;
using System.Collections.Generic;
using Autheris.Application.Streaming.Crypto;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>A SQL Server <c>time</c> column reaches the codec as a TimeSpan; the value must survive an encode and decode round trip.</summary>
public sealed class CdcPayloadCodecTimeValueTests
{
    [Fact]
    public void TimeSpanValue_RoundTripsThroughTheCodec()
    {
        var value = new TimeSpan(13, 45, 12) + TimeSpan.FromTicks(1234567);
        var payload = new CdcChangePayload(
            new Dictionary<string, object?> { ["id"] = 1 },
            null,
            new Dictionary<string, object?> { ["id"] = 1, ["opens_at"] = value },
            BeforeUnknown: false,
            PayloadOversize: false);

        var decoded = CdcPayloadCodec.DecodeChange(CdcPayloadCodec.EncodeChange(payload));

        decoded.After!["opens_at"].ShouldBe(value);
    }
}
