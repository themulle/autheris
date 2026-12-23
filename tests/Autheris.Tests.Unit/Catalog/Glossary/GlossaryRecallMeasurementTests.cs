namespace Autheris.Tests.Unit.Catalog.Glossary;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using Xunit.Abstractions;

/// <summary>
/// Measures how often keyword search finds the expected table for a neutral set of questions: without a glossary, with it, and with the labels of the one
/// broader term added at the weight of a description. The set is small and written for this test, so the numbers compare the variants with each other and
/// say nothing about a real catalog.
/// </summary>
public sealed class GlossaryRecallMeasurementTests(ITestOutputHelper output)
{
    // table | columns | terms of the table
    private const string Tables = """
        wh_mv01|mvid,artno,whno,qty,mvdt|stock_movement
        wh_st01|artno,whno,qty|stock
        wh_loc|whno,aisle,shelf|storage_place
        wh_cnt|artno,cntqty,cntdt|stock_count
        sl_oh|ordno,cusno,orddt,netamt|sales_order
        sl_ol|ordno,lineno,artno,qty|order_line
        sl_qt|qtno,cusno,valdt|quotation
        sl_rt|rtno,ordno,reas|return_delivery
        pu_oh|pono,supno,orddt|purchase_order
        pu_rq|rqno,artno,qty|purchase_request
        pu_gr|grno,pono,grdt|goods_receipt
        md_art|artno,artds,uom|article
        md_cus|cusno,nam1,cntry|customer
        md_sup|supno,nam1,cntry|supplier
        md_emp|empno,lname,depno|employee
        md_dep|depno,depds|department
        fi_inv|invno,cusno,invdt,netamt|customer_invoice
        fi_sinv|sinvno,supno,duedt|supplier_invoice
        fi_pay|payno,invno,paydt,amt|incoming_payment
        fi_dun|dunno,invno,lvl|payment_reminder
        lg_sh|shno,ordno,shdt|shipment
        lg_tr|trno,shno,evt,evtts|tracking_event
        lg_veh|vehno,plate,typ|vehicle
        lg_tour|tourno,vehno,drvno|delivery_tour
        mn_wo|wono,asset,wodt|maintenance_order
        mn_as|asset,assetds,comdt|machine
        mn_flt|fltno,asset,fltts|machine_fault
        qm_in|inno,artno,res|quality_inspection
        qm_df|dfno,inno,dfcd|quality_defect
        sv_tk|tkno,cusno,prio|service_ticket
        """;

    // id | labels, the first one preferred | broader
    private const string Terms = """
        stock_movement|Stock movement,Lagerbewegung,goods movement|inventory
        stock|Stock,Lagerbestand,on hand quantity|inventory
        storage_place|Storage place,Lagerplatz,bin location|inventory
        stock_count|Stock count,Inventur,physical inventory|inventory
        inventory|Inventory management,Lagerverwaltung,warehouse management|
        sales_order|Sales order,Kundenauftrag,customer order|sales_document
        order_line|Order line,Auftragsposition|sales_document
        quotation|Quotation,Angebot,offer|sales_document
        return_delivery|Return,Retoure,sent back goods|sales_document
        sales_document|Sales document,Verkaufsbeleg|
        purchase_order|Purchase order,Bestellung|procurement
        purchase_request|Purchase request,Bedarfsanforderung,requisition|procurement
        goods_receipt|Goods receipt,Wareneingang|procurement
        procurement|Procurement,Einkauf,buying|
        article|Article,Artikel,product,material|
        customer|Customer,Kunde,client|business_partner
        supplier|Supplier,Lieferant,vendor|business_partner
        business_partner|Business partner,Geschäftspartner|
        employee|Employee,Mitarbeiter,staff member|
        department|Department,Abteilung|
        customer_invoice|Customer invoice,Ausgangsrechnung,bill|accounting_document
        supplier_invoice|Supplier invoice,Eingangsrechnung|accounting_document
        incoming_payment|Incoming payment,Zahlungseingang|accounting_document
        payment_reminder|Payment reminder,Mahnung,dunning letter|accounting_document
        accounting_document|Accounting document,Buchungsbeleg|
        shipment|Shipment,Sendung|transport
        tracking_event|Tracking event,Sendungsverfolgung|transport
        vehicle|Vehicle,Fahrzeug,truck|transport
        delivery_tour|Delivery tour,Tour,route|transport
        transport|Transport,Logistik,logistics|
        maintenance_order|Maintenance order,Wartungsauftrag,repair job|asset_management
        machine|Machine,Maschine,equipment|asset_management
        machine_fault|Machine fault,Störung,breakdown|asset_management
        asset_management|Asset management,Anlagenverwaltung|
        quality_inspection|Quality inspection,Qualitätsprüfung|quality
        quality_defect|Quality defect,Mangel|quality
        quality|Quality management,Qualitätsmanagement|
        service_ticket|Service ticket,Störungsmeldung,support case|
        """;

    // question | expected tables, empty for a question no table answers
    private const string Questions = """
        Which goods movements were there today?|wh_mv01
        Lagerbestand je Artikel|wh_st01
        Where is the bin location of a product?|wh_loc
        letzte Inventur|wh_cnt
        open customer orders|sl_oh
        Angebote an Kunden|sl_qt
        goods customers sent back|sl_rt
        open requisitions|pu_rq
        Wareneingang von gestern|pu_gr
        list of vendors|md_sup
        clients by country|md_cus
        staff members per department|md_emp,md_dep
        unpaid bills|fi_inv
        Eingangsrechnungen mit Fälligkeit|fi_sinv
        Mahnungen der letzten Woche|fi_dun
        where is my Sendung|lg_sh,lg_tr
        trucks and their routes|lg_veh,lg_tour
        repair jobs|mn_wo
        machine breakdowns|mn_flt
        Mängel aus der Prüfung|qm_df
        support cases by priority|sv_tk
        warehouse management tables|wh_mv01,wh_st01,wh_loc,wh_cnt
        everything about procurement|pu_oh,pu_rq,pu_gr
        logistics data|lg_sh,lg_tr,lg_veh,lg_tour
        business partners|md_cus,md_sup
        Buchungsbelege|fi_inv,fi_sinv,fi_pay,fi_dun
        weather forecast|
        exchange rates|
        """;

    private enum Variant { NoGlossary, Glossary, GlossaryAndBroader }

    [Fact]
    public async Task A_glossary_raises_recall_and_the_gain_of_broader_terms_is_reported()
    {
        var results = new Dictionary<Variant, (double At3, double At10, int FalseHits)>();
        foreach (var variant in Enum.GetValues<Variant>())
        {
            results[variant] = await MeasureAsync(variant, Lines(Questions));
            output.WriteLine($"{variant}: recall@3 {results[variant].At3:P0}, recall@10 {results[variant].At10:P0}, tables found for questions without an answer {results[variant].FalseHits}");
        }

        foreach (var (name, broad) in new[] { ("specific", false), ("general", true) })
        {
            var questions = Lines(Questions).Where(q => q[1].Length > 0 && q[1].Split(',').Length > 2 == broad).ToList();
            foreach (var variant in Enum.GetValues<Variant>())
            {
                var (at3, at10, _) = await MeasureAsync(variant, questions);
                output.WriteLine($"{name} questions ({questions.Count}), {variant}: recall@3 {at3:P0}, recall@10 {at10:P0}");
            }
        }

        results[Variant.Glossary].At3.ShouldBeGreaterThan(results[Variant.NoGlossary].At3);
        results[Variant.Glossary].FalseHits.ShouldBe(0);
    }

    private static async Task<(double At3, double At10, int FalseHits)> MeasureAsync(Variant variant, List<string[]> questions)
    {
        var concepts = Lines(Terms).ToDictionary(t => t[0], t => (Labels: t[1].Split(','), Broader: t[2]));
        var glossary = new CatalogGlossary(1, concepts.Select(c => GlossaryHarness.Term(c.Key, c.Value.Labels[0], alt: c.Value.Labels[1..])));
        var tables = Lines(Tables).ConvertAll(t =>
        {
            var table = GlossaryHarness.Table(t[0], [.. t[1].Split(',').Select(c => GlossaryHarness.Column(c))], variant == Variant.NoGlossary ? null : [t[2]]);
            var broader = concepts[t[2]].Broader;
            return variant != Variant.GlossaryAndBroader || broader.Length == 0 ? table : table with { Table = table.Table with { Description = string.Join(' ', concepts[broader].Labels) } };
        });
        var engine = new CatalogSearchEngine(
            new NoneEmbeddingGenerator(), Options.Create(new CatalogSearchOptions { GermanWordForms = true }), NullLogger<CatalogSearchEngine>.Instance);
        await engine.RebuildIndexAsync(glossary.Attach(tables));

        var (at3, at10, answered, falseHits) = (0.0, 0.0, 0, 0);
        foreach (var question in questions)
        {
            var hits = engine.Search(new CatalogSearchQuery(question[0], Limit: 10, Mode: CatalogSearchMode.KeywordBm25), static _ => true).Select(h => h.TableIdentifier.TableName).ToList();
            var expected = question[1].Split(',', StringSplitOptions.RemoveEmptyEntries);
            if (expected.Length == 0)
            {
                falseHits += hits.Count;
                continue;
            }

            answered++;
            at3 += (double)hits.Take(3).Intersect(expected).Count() / Math.Min(3, expected.Length);
            at10 += (double)hits.Intersect(expected).Count() / expected.Length;
        }

        return (at3 / answered, at10 / answered, falseHits);
    }

    private static List<string[]> Lines(string text) => [.. text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(l => l.Split('|'))];
}
