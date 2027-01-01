namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>The manifest sync adds new columns of existing tables masked, and only a governance decision releases them.</summary>
[Trait("Category", "Security")]
public sealed class DbtSyncNewColumnsTests
{
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private static readonly DbtGovernanceImportCaller Caller = new(new VirtualFilterActor(new Sid("S-1-5-21-ADMIN"), IsSync: false), IsGatewayAdministrator: true);

    [Fact]
    public async Task New_column_is_added_with_its_mask_in_the_same_write_and_stays_masked_by_later_syncs()
    {
        var env = new Env(FakeSourceColumnProbe.Knowing("customer_note"));

        var result = await env.SyncAsync(("id", "integer"), ("customer_note", "text"));

        result.AddedColumns.ShouldBe([new DbtSyncAddedColumn("sales.dbo.orders", "customer_note", "text")]);
        result.AddedColumnsCount.ShouldBe(1);
        result.SkippedColumns.ShouldBeEmpty();
        var write = env.Tables.UpsertedTables.ShouldHaveSingleItem();
        write.Columns.Select(c => c.ColumnName).ShouldBe(["id", "amount", "customer_note"]);
        write.ColumnMaskingRules["customer_note"].AwaitingDecision.ShouldBeTrue();

        var again = await env.SyncAsync("""{ "classification": "PUBLIC", "sensitivity": "LOW" }""", ("id", "integer"), ("customer_note", "text"));

        again.AddedColumnsCount.ShouldBe(0);
        env.Rule("customer_note").AwaitingDecision.ShouldBeTrue();
        env.Table.Columns.Count.ShouldBe(3);
    }

    [Fact]
    public async Task Dry_run_reports_the_columns_and_writes_nothing()
    {
        var env = new Env(FakeSourceColumnProbe.Knowing("customer_note"));

        var result = await env.SyncAsync(dryRun: true, null, ("customer_note", "text"), ("custmer_note", "text"));

        result.AddedColumns.Select(c => c.Column).ShouldBe(["customer_note"]);
        result.SkippedColumns.ShouldBe([new DbtSyncSkippedColumn("sales.dbo.orders", "custmer_note", DbtSyncSkipReasons.ColumnNotInSource)]);
        env.Tables.UpsertCalls.ShouldBe(0);
    }

    [Theory]
    [InlineData(SourceColumnProbeStatus.Unavailable, DbtSyncSkipReasons.SourceUnavailable, 1)]
    [InlineData(SourceColumnProbeStatus.Refused, DbtSyncSkipReasons.SourceRefused, 1)]
    [InlineData(SourceColumnProbeStatus.NotSql, DbtSyncSkipReasons.DataSourceNotSql, 1)]
    [InlineData(SourceColumnProbeStatus.TimedOut, DbtSyncSkipReasons.SourceTimeout, 1)]
    [InlineData(SourceColumnProbeStatus.LimitReached, DbtSyncSkipReasons.QuestionLimit, 1)]
    [InlineData(SourceColumnProbeStatus.Delegated, DbtSyncSkipReasons.DelegatedSource, 1)]
    [InlineData(SourceColumnProbeStatus.GrantedInUnityCatalog, DbtSyncSkipReasons.UnityCatalogGrant, 1)]
    public async Task Column_of_a_source_that_does_not_answer_is_reported_and_not_added(SourceColumnProbeStatus status, string reason, int questions)
    {
        var probe = new FakeSourceColumnProbe(status);
        var env = new Env(probe);

        var result = await env.SyncAsync(("customer_note", "text"));

        result.Success.ShouldBeTrue();
        result.SkippedColumns.ShouldHaveSingleItem().Reason.ShouldBe(reason);
        result.Warnings.ShouldContain(w => w.Contains("skippedColumns", StringComparison.Ordinal));
        env.Table.Columns.Count.ShouldBe(2);
        probe.Questions.Count.ShouldBe(questions);
    }

    [Fact]
    public async Task Sync_without_adding_columns_reports_them_and_asks_no_source()
    {
        var probe = FakeSourceColumnProbe.Knowing("customer_note");
        var env = new Env(probe);

        var result = await env.SyncAsync(false, null, Caller with { AddColumns = false }, ("id", "integer"), ("customer_note", "text"));

        result.Success.ShouldBeTrue();
        result.AddedColumnsCount.ShouldBe(0);
        result.SkippedColumns.ShouldBe([new DbtSyncSkippedColumn("sales.dbo.orders", "customer_note", DbtSyncSkipReasons.NotRequested)]);
        env.Table.Columns.Count.ShouldBe(2);
        env.Table.ColumnMaskingRules.ShouldBeEmpty();
        probe.Questions.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("\"constraints\": [ { \"type\": \"primary_key\", \"columns\": [\"id\", \"customer_note\"] } ]", "{}", "skipped primary key declaration")]
    [InlineData("\"constraints\": [ { \"type\": \"unique\", \"columns\": [\"customer_note\"] } ]", "{}", "skipped unique key")]
    [InlineData("\"constraints\": []", "{ \"indexes\": [ { \"columns\": [\"customer_note\"], \"unique\": true } ] }", "meta.indexes key definition dropped")]
    public async Task Key_over_a_new_column_waits_for_the_decision(string constraints, string meta, string warning)
    {
        var env = new Env(FakeSourceColumnProbe.Knowing("customer_note"));
        env.Tables.Add(env.Table with { PrimaryKeyColumns = ["id"], Table = env.Table.Table with { DbtUniqueId = "model.shop.orders" } });
        env.ModelKeys = (constraints, meta);

        var result = await env.SyncAsync(("id", "integer"), ("customer_note", "text"));

        result.AddedColumnsCount.ShouldBe(1);
        env.Table.PrimaryKeyColumns.ShouldBe(["id"]);
        env.Table.Indexes.ShouldBeEmpty();
        result.Warnings.ShouldContain(w => w.Contains(warning, StringComparison.Ordinal) && w.Contains(DbtSyncReasonCodes.KeyUndecidedColumn, StringComparison.Ordinal));

        (await env.GovernAsync("""{ "masking_rule": "none" }""")).Success.ShouldBeTrue();
        await env.SyncAsync(("id", "integer"), ("customer_note", "text"));
        env.Table.PrimaryKeyColumns.Concat(env.Table.Indexes.SelectMany(i => i.Columns)).ShouldContain("customer_note");
    }

    [Fact]
    public async Task Names_that_cannot_be_columns_are_skipped_without_asking_and_case_does_not_make_a_new_column()
    {
        var probe = FakeSourceColumnProbe.Knowing("fine", "FINE", "AMOUNT");
        var env = new Env(probe);

        var result = await env.SyncAsync(("AMOUNT", "integer"), ("bad name; x", "text"), ("fine", "text"), ("FINE", "text"), ("typed", new string('x', 300)));

        result.AddedColumnsCount.ShouldBe(1);
        string.Equals(result.AddedColumns[0].Column, "fine", StringComparison.OrdinalIgnoreCase).ShouldBeTrue();
        result.SkippedColumns.Select(c => c.Reason).ShouldBe([DbtSyncSkipReasons.InvalidIdentifier, DbtSyncSkipReasons.InvalidDataType], ignoreOrder: true);
        probe.Questions.ShouldHaveSingleItem().Count.ShouldBe(1);
    }

    [Fact]
    public async Task More_columns_than_a_table_can_have_are_refused_as_a_whole_and_the_report_is_capped()
    {
        var names = Enumerable.Range(0, 1200).Select(i => ($"c{i}", "text")).ToArray();
        var probe = FakeSourceColumnProbe.Knowing([.. names.Select(n => n.Item1)]);
        var env = new Env(probe);

        var refused = await env.SyncAsync(names);
        refused.SkippedColumnsCount.ShouldBe(1200);
        refused.SkippedColumns.Count.ShouldBe(500);
        refused.SkippedColumnsTruncated.ShouldBeTrue();
        refused.SkippedColumns.ShouldAllBe(c => c.Reason == DbtSyncSkipReasons.ColumnLimit);
        probe.Questions.ShouldBeEmpty();

        var added = await env.SyncAsync(names[..900]);
        added.AddedColumnsCount.ShouldBe(900);
        added.AddedColumns.Count.ShouldBe(500);
        env.Table.ColumnMaskingRules.Values.Count(r => r.AwaitingDecision).ShouldBe(900);
    }

    [Fact]
    public async Task Sync_does_not_protect_again_what_was_decided_between_its_read_and_its_write()
    {
        var env = new Env(FakeSourceColumnProbe.Knowing("customer_note"));
        env.Tables.OnUpsert = _ =>
        {
            env.Tables.OnUpsert = null;
            var stored = env.Table;
            env.Tables.Add(stored with { Columns = [.. stored.Columns, new TableColumn { Id = Guid.NewGuid(), TableId = stored.Table.Id, ColumnName = "customer_note", DataType = "text" }] });
        };

        await env.SyncAsync(("customer_note", "text"));

        env.Table.ColumnMaskingRules.ShouldNotContainKey("customer_note");
    }

    [Theory]
    [InlineData("""{ "masking_rule": "MASK_EMAIL" }""", "MASK_EMAIL")]
    [InlineData("""{ "masking_rule": "REDACT" }""", "REDACT")]
    [InlineData("""{ "sensitivity": "HIGH" }""", "REDACT")]
    [InlineData("""{ "sensitivity": "NORMAL" }""", null)]
    [InlineData("""{ "masking_rule": "none" }""", null)]
    [InlineData("""{ "masking_rule": false }""", null)]
    [InlineData("""{ "masking_rule": "none", "sensitivity": "HIGH" }""", "REDACT")]
    public async Task Governance_import_decides_the_column(string declaration, string? rule)
    {
        var env = new Env(FakeSourceColumnProbe.Knowing("customer_note"));
        await env.SyncAsync(("customer_note", "text"));

        var result = await env.GovernAsync(declaration);

        result.Success.ShouldBeTrue(result.ErrorMessage);
        result.ReleasedColumnsCount.ShouldBe(rule is null ? 1 : 0);
        result.ReleasedColumns.ShouldBe(rule is null ? [new DbtReleasedColumn("sales.dbo.orders", "customer_note")] : []);
        if (rule is null)
        {
            env.Table.ColumnMaskingRules.ShouldNotContainKey("customer_note");
        }
        else
        {
            env.Rule("customer_note").RuleType.ShouldBe(rule);
            env.Rule("customer_note").AwaitingDecision.ShouldBeFalse();
        }

        // Decided once, the usual rule applies: the import cannot relax it, and a sync changes nothing.
        await env.SyncAsync(("customer_note", "text"));
        (env.Table.ColumnMaskingRules.TryGetValue("customer_note", out var after) ? after.RuleType : null).ShouldBe(rule);
        if (rule is not null)
        {
            (await env.GovernAsync("""{ "masking_rule": "none" }""")).Success.ShouldBeFalse();
        }
    }

    [Theory]
    [InlineData("""{ "description": "A note" }""", false)]
    [InlineData("""{ "sensitivity": "" }""", false)]
    [InlineData("""{ "sensitivity": null }""", false)]
    [InlineData("""{ "masking_rule": null }""", false)]
    [InlineData("""{ "masking_rule": "" }""", false)]
    [InlineData("""{ "masking_rule": "  " }""", false)]
    [InlineData("""{ "masking_rule": null, "sensitivity": null, "description": "A note" }""", false)]
    [InlineData("""{ "masking_rule": null }""", true)]
    [InlineData("""{ "description": "A note" }""", true)]
    public async Task Governance_import_that_says_nothing_about_protection_leaves_the_column_undecided(string declaration, bool replace)
    {
        var env = new Env(FakeSourceColumnProbe.Knowing("customer_note"));
        await env.SyncAsync(("customer_note", "text"));

        var result = await env.GovernAsync(declaration, replace: replace);

        result.Success.ShouldBeTrue();
        result.ReleasedColumns.ShouldBeEmpty();
        env.Rule("customer_note").AwaitingDecision.ShouldBeTrue();
    }

    [Fact]
    public async Task Governance_import_ignores_a_column_it_does_not_know_when_it_declares_nothing_for_it()
    {
        var env = new Env(FakeSourceColumnProbe.Knowing());

        var result = await env.GovernAsync("""{ "masking_rule": null, "sensitivity": "" }""");

        result.Success.ShouldBeTrue(result.ErrorMessage);
        result.Warnings.ShouldContain(w => w.Contains("customer_note", StringComparison.Ordinal) && w.Contains("ignored", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(SourceColumnProbeStatus.Answered, "customer_note", DbtUnknownColumnCodes.AwaitsSync, true)]
    [InlineData(SourceColumnProbeStatus.Answered, "other", DbtUnknownColumnCodes.Unknown, false)]
    [InlineData(SourceColumnProbeStatus.Unavailable, "customer_note_", DbtUnknownColumnCodes.Unverified, false)]
    [InlineData(SourceColumnProbeStatus.Delegated, "", DbtUnknownColumnCodes.NotSynced, false)]
    [InlineData(SourceColumnProbeStatus.GrantedInUnityCatalog, "", DbtUnknownColumnCodes.Unknown, false)]
    public async Task Governance_dry_run_tells_a_column_of_the_next_sync_from_an_unknown_one(SourceColumnProbeStatus status, string known, string code, bool passes)
    {
        var env = new Env(new FakeSourceColumnProbe(status, known));
        const string declaration = """{ "masking_rule": "MASK_EMAIL" }""";

        var dryRun = await env.GovernAsync(declaration, dryRun: true);
        dryRun.Success.ShouldBe(passes, dryRun.ErrorMessage);
        dryRun.UnknownColumns.ShouldBe([new DbtUnknownColumn("sales.dbo.orders", "customer_note", code)]);
        dryRun.MaskingRulesCount.ShouldBe(passes ? 1 : 0);

        // Applied without the sync the import is refused in every case.
        var applied = await env.GovernAsync(declaration);
        applied.Success.ShouldBeFalse();
        applied.UnknownColumns.ShouldHaveSingleItem().Code.ShouldBe(code);
        env.Tables.UpsertCalls.ShouldBe(0);
    }

    [Theory]
    [InlineData("""{ "sensitivity": "CONFIDENTIAL" }""", true)]
    [InlineData("""{ "classification": "SECRET" }""", true)]
    [InlineData("""{ "pii": true }""", true)]
    [InlineData("""{ "sensitivity": "INTERNAL", "classification": "PUBLIC" }""", false)]
    [InlineData("{}", false)]
    public async Task Granted_table_takes_only_a_new_column_that_the_manifest_protects(string meta, bool added)
    {
        var env = new Env(Granted("customer_note"));

        var result = await env.SyncAsync(meta, ("customer_note", "text"));

        result.AddedColumnsCount.ShouldBe(added ? 1 : 0);
        env.Table.ColumnMaskingRules.ContainsKey("customer_note").ShouldBe(added);
        if (added)
        {
            env.Rule("customer_note").AwaitingDecision.ShouldBeTrue();
            result.Warnings.ShouldContain(w => w.Contains("sales.dbo.orders", StringComparison.Ordinal) && w.Contains("withdrawn", StringComparison.Ordinal));
        }
        else
        {
            result.SkippedColumns.ShouldHaveSingleItem().Reason.ShouldBe(DbtSyncSkipReasons.UnityCatalogGrant);
            result.Warnings.ShouldContain(w => w.Contains("declare its protection", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Protected_column_of_a_granted_table_does_not_bring_the_others_along()
    {
        var env = new Env(Granted("a", "b_email"));

        var result = await env.SyncAsync(false, null, Caller, ("a", "text"), ("b_email", "text"));
        result.AddedColumnsCount.ShouldBe(0, "a name declares nothing");

        env.Tags = """["email"]""";
        (await env.SyncAsync(("b_email", "text"))).AddedColumns.ShouldHaveSingleItem().Column.ShouldBe("b_email");
        env.Tags = "[]";
        (await env.SyncAsync(("a", "text"), ("b_email", "text"))).SkippedColumns.ShouldHaveSingleItem().Column.ShouldBe("a");
    }

    [Theory]
    [InlineData("""{ "masking_rule": "MASK_EMAIL", "data_type": "varchar(50)" }""", "MASK_EMAIL", "varchar(50)")]
    [InlineData("""{ "sensitivity": "HIGH" }""", "REDACT", "string")]
    public async Task Governance_import_registers_a_protected_column_of_a_granted_table_in_one_write(string declaration, string rule, string type)
    {
        var env = new Env(Granted("customer_note"));

        var dryRun = await env.GovernAsync(declaration, dryRun: true);
        dryRun.Success.ShouldBeTrue(dryRun.ErrorMessage);
        env.Tables.UpsertCalls.ShouldBe(0);

        var result = await env.GovernAsync(declaration);

        result.Success.ShouldBeTrue(result.ErrorMessage);
        result.UnknownColumns.ShouldBe([new DbtUnknownColumn("sales.dbo.orders", "customer_note", DbtUnknownColumnCodes.Registered)]);
        result.UnknownColumns.ShouldBe(dryRun.UnknownColumns);
        result.ReleasedColumns.ShouldBeEmpty();
        var write = env.Tables.UpsertedTables.ShouldHaveSingleItem();
        write.Columns.Single(c => c.ColumnName == "customer_note").DataType.ShouldBe(type);
        (write.ColumnMaskingRules["customer_note"].RuleType, write.ColumnMaskingRules["customer_note"].AwaitingDecision).ShouldBe((rule, false));
    }

    [Theory]
    [InlineData("""{ "masking_rule": "none" }""")]
    [InlineData("""{ "masking_rule": false, "sensitivity": "INTERNAL" }""")]
    [InlineData("""{ "masking_rule": "false", "sensitivity": "INTERNAL" }""")]
    [InlineData("""{ "masking_rule": "null" }""")]
    [InlineData("""{ "sensitivity": "NORMAL" }""")]
    public async Task Governance_import_ignores_an_unprotected_column_of_a_granted_table(string declaration)
    {
        // On every table: the same file must not be refused once a grant has ended.
        foreach (var status in new[] { SourceColumnProbeStatus.GrantedInUnityCatalog, SourceColumnProbeStatus.Answered, SourceColumnProbeStatus.Delegated, SourceColumnProbeStatus.Unavailable })
        {
            var env = new Env(new FakeSourceColumnProbe(status, "customer_note"));

            var result = await env.GovernAsync(declaration);

            result.Success.ShouldBeTrue(result.ErrorMessage);
            result.UnknownColumns.ShouldBeEmpty();
            result.Warnings.ShouldContain(w => w.Contains("customer_note", StringComparison.Ordinal) && w.Contains("ignored", StringComparison.Ordinal));
            env.Table.Columns.Count.ShouldBe(2);
        }
    }

    [Theory]
    [InlineData(null, "numeric(10,2)", "numeric(10,2)")]
    [InlineData("text", "numeric(10,2)", "text")]
    [InlineData(null, null, "string")]
    public async Task Sync_corrects_the_type_of_a_column_that_was_registered_without_one(string? registered, string? manifest, string expected)
    {
        var env = new Env(Granted("customer_note"));
        var type = registered is null ? string.Empty : $", \"data_type\": \"{registered}\"";
        var result = await env.GovernAsync("{ \"masking_rule\": \"REDACT\"" + type + " }");
        result.Warnings.Any(w => w.Contains("type 'string'", StringComparison.Ordinal)).ShouldBe(registered is null);

        // A sync that names no type, in between, loses nothing.
        (await env.SyncAsync(("customer_note", string.Empty))).RemovedColumnMetaKeys.ShouldBeEmpty();
        env.Table.GetColumn("customer_note")!.DataType.ShouldBe(registered ?? "string");

        await env.SyncAsync(("customer_note", manifest ?? string.Empty), ("amount", "text"));

        env.Table.GetColumn("customer_note")!.DataType.ShouldBe(expected);
        env.Table.GetColumn("amount")!.DataType.ShouldBe("integer", "the sync leaves every other stored type alone");
        env.Rule("customer_note").RuleType.ShouldBe("REDACT");

        // Corrected once, it is a stored type like every other.
        await env.SyncAsync(("customer_note", "date"));
        env.Table.GetColumn("customer_note")!.DataType.ShouldBe(registered is null && manifest is null ? "date" : expected);
    }

    [Theory]
    [InlineData("string")]
    [InlineData("varchar(20)")]
    public async Task Sync_keeps_a_type_that_an_uploaded_definition_has_set_since(string uploaded)
    {
        var env = new Env(Granted("customer_note"));
        (await env.GovernAsync("""{ "masking_rule": "REDACT" }""")).Success.ShouldBeTrue();

        // As the definition endpoint writes it: every column with its type, no meta.
        var stored = env.Table;
        await env.Tables.UpsertTableMetadataAsync(stored with
        {
            Columns = [.. stored.Columns.Select(c => new TableColumn { Id = c.Id, TableId = c.TableId, ColumnName = c.ColumnName, DataType = c.ColumnName == "customer_note" ? uploaded : c.DataType })],
            ReplaceColumns = true,
            WriteIntent = new CatalogWriteIntent { IncomingOwnsRouting = true, IsDirectEdit = true }
        });

        (await env.SyncAsync(("customer_note", "date"))).RemovedColumnMetaKeys.ShouldBeEmpty();
        await env.SyncAsync(("customer_note", "date"));

        env.Table.GetColumn("customer_note")!.DataType.ShouldBe(uploaded);
        env.Rule("customer_note").RuleType.ShouldBe("REDACT");
    }

    [Theory]
    [InlineData("autheris.default_type")]
    [InlineData("Autheris.Default_Type")]
    public async Task Neither_a_manifest_nor_a_governance_file_can_mark_a_type_as_the_default(string key)
    {
        var env = new Env(FakeSourceColumnProbe.Knowing("added"));
        var id = env.Table.Columns[0];
        env.Tables.Add(env.Table with { Columns = [new TableColumn { Id = id.Id, TableId = id.TableId, ColumnName = id.ColumnName, DataType = "string" }, .. env.Table.Columns.Skip(1)] });
        var mark = "{ \"" + key + "\": \"true\" }";

        await env.SyncAsync(mark, ("id", "string"), ("added", string.Empty));
        (await env.GovernFileAsync("{ \"classifications\": [ { \"database\": \"sales\", \"schema\": \"dbo\", \"table\": \"orders\", \"columns\": { \"id\": " + mark + " } } ] }")).Success.ShouldBeTrue();
        await env.SyncAsync(mark, ("id", "date"), ("added", "date"));

        env.Table.GetColumn("id")!.DataType.ShouldBe("string");
        env.Table.GetColumn("added")!.DataType.ShouldBe("string");
        env.Table.Columns.ShouldAllBe(c => !c.Meta.Keys.Any(k => k.Equals(key, StringComparison.OrdinalIgnoreCase)));
    }

    [Theory]
    [InlineData("orders", "ORDERS")]
    [InlineData("orders", "orders")]
    public async Task Governance_file_that_names_a_table_twice_is_refused(string first, string second)
    {
        var env = new Env(FakeSourceColumnProbe.Knowing());
        static string Entry(string table, string column) =>
            "{ \"database\": \"sales\", \"schema\": \"dbo\", \"table\": \"" + table + "\", \"columns\": { \"" + column + "\": { \"masking_rule\": \"REDACT\" } } }";

        var result = await env.GovernFileAsync("{ \"classifications\": [ " + Entry(first, "id") + ", " + Entry(second, "amount") + " ] }");

        result.Success.ShouldBeFalse();
        result.ErrorMessage.ShouldNotBeNull().ShouldContain("'sales.dbo.orders' is named more than once");
        env.Table.ColumnMaskingRules.ShouldBeEmpty();
        env.Tables.UpsertCalls.ShouldBe(0);
    }

    [Theory]
    [InlineData("true")]
    [InlineData("0")]
    [InlineData("""["HASH"]""")]
    public async Task Masking_rule_of_another_type_is_refused_like_an_unknown_name(string rule)
    {
        var env = new Env(FakeSourceColumnProbe.Knowing("customer_note"));
        await env.SyncAsync(("customer_note", "text"));

        await Should.ThrowAsync<ArgumentException>(() => env.GovernAsync("{ \"masking_rule\": " + rule + ", \"sensitivity\": \"INTERNAL\" }"));

        env.Rule("customer_note").AwaitingDecision.ShouldBeTrue();
    }

    [Theory]
    [InlineData(SourceColumnProbeStatus.LimitReached, "questions")]
    [InlineData(SourceColumnProbeStatus.Refused, "permission")]
    [InlineData(SourceColumnProbeStatus.TimedOut, "in time")]
    [InlineData(SourceColumnProbeStatus.Unavailable, "reached")]
    public async Task Governance_import_says_why_the_source_gave_no_answer(SourceColumnProbeStatus status, string reason)
    {
        var result = await new Env(new FakeSourceColumnProbe(status)).GovernAsync("""{ "masking_rule": "REDACT" }""");

        result.UnknownColumns.ShouldHaveSingleItem().Code.ShouldBe(DbtUnknownColumnCodes.Unverified);
        result.ErrorMessage.ShouldNotBeNull().ShouldContain(reason);
    }

    private static FakeSourceColumnProbe Granted(params string[] known) => new(SourceColumnProbeStatus.GrantedInUnityCatalog, known);

    [Fact]
    public async Task Governance_dry_run_checks_the_declared_rule_of_a_column_of_the_next_sync()
    {
        var env = new Env(FakeSourceColumnProbe.Knowing("customer_note"));

        await Should.ThrowAsync<ArgumentException>(() => env.GovernAsync("""{ "masking_rule": "NO_SUCH_RULE" }""", dryRun: true));
    }

    private sealed class Env
    {
        private readonly DbtMetadataIngestionService _service;

        public InMemoryTableMetadataRepository Tables { get; }

        public TableMetadata Table => Tables.Peek(Orders)!;

        /// <summary>The constraints and the meta of the table as a model; without it the manifest declares the table as a source.</summary>
        public (string Constraints, string Meta)? ModelKeys { get; set; }

        /// <summary>The tags of every column in the manifest.</summary>
        public string Tags { get; set; } = "[]";

        public MaskingRule Rule(string column) => Table.ColumnMaskingRules[column];

        public Env(ISourceColumnProbe probe)
        {
            var id = Guid.NewGuid();
            Tables = new InMemoryTableMetadataRepository(new TableMetadata
            {
                Identifier = Orders,
                Table = new Table { Id = id, SourceName = "sales", SchemaName = "dbo", TableName = "orders", DisplayName = "orders", SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql, DbtUniqueId = "source.shop.raw.orders" },
                Columns =
                [
                    new TableColumn { Id = Guid.NewGuid(), TableId = id, ColumnName = "id", DataType = "integer" },
                    new TableColumn { Id = Guid.NewGuid(), TableId = id, ColumnName = "amount", DataType = "integer" }
                ]
            });
            _service = new DbtMetadataIngestionService(
                proposalRepository: new InMemoryDbtProposalRepository(),
                metadataRepository: Tables,
                lineageGraphStore: new InMemoryLineageGraphStore(),
                epochRepository: null,
                gatewayOptions: Options.Create(new GatewayOptions()),
                sqlEndpointLoader: null,
                relationRepository: null,
                virtualFilterAdmin: null,
                tagImport: null,
                artifactStore: null,
                testTargetMap: null,
                logger: NullLogger<DbtMetadataIngestionService>.Instance,
                auditLog: new InMemoryAuditLogRepository(),
                columnProbe: probe);
        }

        public Task<DbtSyncResult> SyncAsync(params (string Name, string Type)[] columns) => SyncAsync(false, null, columns);

        public Task<DbtSyncResult> SyncAsync(string meta, params (string Name, string Type)[] columns) => SyncAsync(false, meta, columns);

        public Task<DbtSyncResult> SyncAsync(bool dryRun, string? meta, params (string Name, string Type)[] columns) => SyncAsync(dryRun, meta, Caller, columns);

        public async Task<DbtSyncResult> SyncAsync(bool dryRun, string? meta, DbtGovernanceImportCaller caller, params (string Name, string Type)[] columns)
        {
            var declared = string.Join(",", columns.Select(c =>
                $"{JsonSerializer.Serialize(c.Name)}: {{ \"name\": {JsonSerializer.Serialize(c.Name)}, \"data_type\": {JsonSerializer.Serialize(c.Type)}, \"tags\": {Tags}, \"meta\": {meta ?? "{}"} }}"));
            var manifest = "{ \"metadata\": { \"dbt_version\": \"1.8.0\" }, \"nodes\": {}, \"sources\": { \"source.shop.raw.orders\": { \"name\": \"orders\", \"identifier\": \"orders\", "
                + "\"source_name\": \"raw\", \"database\": \"sales\", \"schema\": \"dbo\", \"resource_type\": \"source\", \"meta\": {}, \"columns\": {" + declared + "} } } }";
            if (ModelKeys is var (constraints, tableMeta))
            {
                manifest = "{ \"metadata\": { \"dbt_version\": \"1.8.0\" }, \"sources\": {}, \"nodes\": { \"model.shop.orders\": { \"name\": \"orders\", \"resource_type\": \"model\", \"database\": \"sales\", "
                    + "\"schema\": \"dbo\", \"config\": { \"materialized\": \"table\" }, \"depends_on\": { \"nodes\": [] }, \"meta\": " + tableMeta + ", " + constraints + ", \"columns\": {" + declared + "} } } }";
            }

            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
            return await _service.IngestManifestStreamAsync(stream, caller, dryRun);
        }

        public async Task<DbtGovernanceSyncResult> GovernAsync(string column, bool dryRun = false, bool replace = false)
        {
            return await GovernFileAsync("{ \"classifications\": [ { \"database\": \"sales\", \"schema\": \"dbo\", \"table\": \"orders\", \"columns\": { \"customer_note\": " + column + " } } ] }", dryRun, replace);
        }

        public async Task<DbtGovernanceSyncResult> GovernFileAsync(string payload, bool dryRun = false, bool replace = false)
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(payload));
            return await _service.IngestGovernanceStreamAsync(stream, Caller, dryRun, replace);
        }
    }
}
