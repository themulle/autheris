namespace Autheris.Tests.Unit.Streaming;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>A webhook cannot answer a HitL step-up challenge: events of step-up tables never leave through a CDC webhook (#1724).</summary>
[Trait("Category", "Security")]
public sealed partial class CdcWebhookDeliveryServiceTests
{
    private static readonly TableIdentifier Invoices = new("sales", "public", "invoices");

    private static CdcEvent EventOf(TableIdentifier table, string eventId) =>
        new(eventId, table, CdcOperation.Insert, "tenant-a", null,
            new Dictionary<string, object?> { ["id"] = 7, ["name"] = "visible", ["ssn"] = "123-45-6789" }, Now);

    [Fact]
    public async Task StepUp_TableEvent_IsNeverEnqueued()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.StepUp!.StepUpTables.Add(Orders);
        var service = f.Create();

        await service.ProcessEventAsync(Event(), default);

        f.Outbox.Rows.ShouldBeEmpty();
        // Dropped before the creator principal and the payload are built.
        f.Enforcer.Principals.ShouldBeEmpty();
        f.StepUp.Calls.ShouldHaveSingleItem().ShouldBe((Orders, "tenant-a"));
    }

    [Fact]
    public async Task StepUp_NonStepUpTable_IsDelivered()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.StepUp!.StepUpTables.Add(Invoices);
        var service = f.Create();

        await service.ProcessEventAsync(Event(), default);
        await service.ProcessEventAsync(EventOf(Invoices, "pg_invoices_1"), default);

        var row = f.Outbox.Rows.ShouldHaveSingleItem();
        row.PayloadJson.ShouldContain("visible");
        row.PayloadJson.ShouldNotContain("invoices");
    }

    [Fact]
    public async Task StepUp_TableFlippedMidStream_StopsEmitting()
    {
        var f = new Fixture();
        await f.AddSubscription();
        var service = f.Create();

        await service.ProcessEventAsync(Event(eventId: "pg_orders_1"), default);
        f.Outbox.Rows.Count.ShouldBe(1);

        f.StepUp!.StepUpTables.Add(Orders);
        await service.ProcessEventAsync(Event(eventId: "pg_orders_2"), default);
        await service.ProcessEventAsync(Event(eventId: "pg_orders_3"), default);

        f.Outbox.Rows.Count.ShouldBe(1);
    }

    [Fact]
    public async Task StepUp_ClassificationThrows_DropsEvent()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.StepUp!.Throw = new InvalidOperationException("metadata store down: sales.public.orders");
        var service = f.Create();

        await service.ProcessEventAsync(Event(), default);

        f.Outbox.Rows.ShouldBeEmpty();
        f.Enforcer.Principals.ShouldBeEmpty();

        // The stream keeps flowing: the next event is delivered once the check works again.
        f.StepUp.Throw = null;
        await service.ProcessEventAsync(Event(eventId: "pg_orders_9"), default);
        f.Outbox.Rows.Count.ShouldBe(1);
    }

    [Fact]
    public async Task StepUp_NoEnforcer_DropsEvent()
    {
        var f = new Fixture { StepUp = null };
        await f.AddSubscription();
        var service = f.Create();

        await service.ProcessEventAsync(Event(), default);

        f.Outbox.Rows.ShouldBeEmpty();
        f.Enforcer.Principals.ShouldBeEmpty();
    }

    [Fact]
    public async Task StepUp_Disabled_DeliversStepUpTable()
    {
        var f = new Fixture { StepUp = null, Gateway = new GatewayOptions { HitLStepUp = new HitLStepUpOptions { Enabled = false } } };
        await f.AddSubscription();
        var service = f.Create();

        await service.ProcessEventAsync(Event(), default);

        f.Outbox.Rows.Count.ShouldBe(1);
    }

    [Fact]
    public async Task StepUp_Drop_IsAuditedAsCountOnly()
    {
        var reasons = new List<string>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (inst, l) =>
        {
            if (inst.Name == "autheris_cdc_webhook_dropped_total")
            {
                l.EnableMeasurementEvents(inst);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var t in tags)
            {
                if (t.Key == "reason")
                {
                    lock (reasons) { reasons.Add((string)t.Value!); }
                }
            }
        });
        listener.Start();

        var f = new Fixture();
        await f.AddSubscription();
        f.StepUp!.StepUpTables.Add(Orders);
        var service = f.Create();

        await service.ProcessEventAsync(Event(eventId: "pg_orders_1"), default);
        await service.ProcessEventAsync(Event(eventId: "pg_orders_2"), default);
        await service.FlushAuditAsync(default);

        lock (reasons)
        {
            reasons.ShouldContain("step_up");
        }

        var entry = f.AuditEntries.ShouldHaveSingleItem();
        entry.Decision.ShouldBe("DENY");
        using var details = JsonDocument.Parse(entry.DetailsJson);
        details.RootElement.GetProperty("droppedStepUp").GetInt32().ShouldBe(2);
        details.RootElement.GetProperty("enqueued").GetInt32().ShouldBe(0);
        entry.DetailsJson.ShouldNotContain("visible");
        entry.DetailsJson.ShouldNotContain("123-45-6789");
        entry.DetailsJson.ShouldNotContain("orders");
    }

    [Fact]
    public async Task StepUp_HostRegistration_DeliversNonStepUpTable_AndDropsStepUpTable()
    {
        // The host's own registration (scoped enforcer, resolved per event from a delivery scope without an HTTP request) must
        // classify, not fail closed for every event: a non-step-up table is delivered, a SECRET-classified one is dropped.
        var metadata = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(
            TableOf(Orders),
            TableOf(Invoices, new ColumnClassification { TableColumnId = "invoices.ssn", Code = "SECRET", Source = "test" }));
        var f = new Fixture { StepUp = null, HostStepUpMetadata = metadata };
        f.Gateway.HitLStepUp.Enabled.ShouldBeTrue();
        await f.AddSubscription();
        var service = f.Create();

        await service.ProcessEventAsync(Event(eventId: "pg_orders_1"), default);
        await service.ProcessEventAsync(EventOf(Invoices, "pg_invoices_1"), default);

        var row = f.Outbox.Rows.ShouldHaveSingleItem();
        row.PayloadJson.ShouldContain("orders");
        row.PayloadJson.ShouldNotContain("invoices");
        metadata.GetCalls.ShouldContain(Invoices);
    }

    private static TableMetadata TableOf(TableIdentifier table, ColumnClassification? ssnClassification = null) => new()
    {
        Identifier = table,
        Table = new Table { SourceName = table.Domain, SchemaName = table.Schema, TableName = table.TableName },
        Columns = [new TableColumn { ColumnName = "id" }, new TableColumn { ColumnName = "name" }, new TableColumn { ColumnName = "ssn" }],
        ColumnClassifications = ssnClassification is null
            ? new Dictionary<string, IReadOnlyList<ColumnClassification>>()
            : new Dictionary<string, IReadOnlyList<ColumnClassification>> { ["ssn"] = [ssnClassification] }
    };

    /// <summary>Classifies the tables in <see cref="StepUpTables"/> as step-up tables; everything else is not.</summary>
    internal sealed class FakeStepUpEnforcer : IHitLStepUpEnforcer
    {
        public HashSet<TableIdentifier> StepUpTables { get; } = [];
        public Exception? Throw { get; set; }
        public List<(TableIdentifier Table, string? Tenant)> Calls { get; } = [];

        public ValueTask<bool> IsTableStepUpRestrictedAsync(
            TableIdentifier table, TableAccessDecision? decision, TableMetadata? metadata, string? tenantId, CancellationToken ct = default)
        {
            lock (Calls)
            {
                Calls.Add((table, tenantId));
            }

            return Throw is { } ex ? throw ex : ValueTask.FromResult(StepUpTables.Contains(table));
        }

        public ValueTask<HitLStepUpOutcome> EnforceAsync(HitLStepUpRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException("Webhook delivery never runs a challenge.");
    }
}
