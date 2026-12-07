namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using Autheris.Api.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class CrossTenantDenialAuditLimiterTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 7, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public void SuppressedDenials_AreCountedByReason()
    {
        // SEC-1625-10: a suppressed audit entry is only counted, in a metric with a fixed reason.
        var reasons = new List<string>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Name == "autheris.audit.cross_tenant_denial_suppressed")
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, value, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "reason")
                {
                    lock (reasons) { reasons.Add((string)tag.Value!); }
                }
            }
        });
        listener.Start();

        var limiter = new CrossTenantDenialAuditLimiter(globalPerMinute: 1);

        limiter.TryAcquire("a", T0).ShouldBeTrue();
        limiter.TryAcquire("a", T0.AddSeconds(1)).ShouldBeFalse();
        limiter.TryAcquire("b", T0.AddSeconds(2)).ShouldBeFalse();

        limiter.Suppressed.ShouldBe(2);
        lock (reasons)
        {
            reasons.ShouldContain("principal");
            reasons.ShouldContain("global");
        }
    }

    [Fact]
    public void FullTable_SweepIsThrottled_AndStillSuppresses()
    {
        var limiter = new CrossTenantDenialAuditLimiter(globalPerMinute: int.MaxValue);
        for (var i = 0; i < 10_000; i++)
        {
            limiter.TryAcquire("p" + i, T0).ShouldBeTrue();
        }

        // Table full, nothing expired: suppressed; a second call inside the interval must not sweep again and stays suppressed.
        limiter.TryAcquire("new1", T0.AddSeconds(1)).ShouldBeFalse();
        limiter.TryAcquire("new2", T0.AddSeconds(2)).ShouldBeFalse();

        // After the interval the entries have expired and the sweep frees the table.
        limiter.TryAcquire("new3", T0.AddSeconds(61)).ShouldBeTrue();
    }
}
