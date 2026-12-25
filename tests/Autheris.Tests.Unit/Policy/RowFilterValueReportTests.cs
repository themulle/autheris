namespace Autheris.Tests.Unit.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using Xunit;

/// <summary>The report of stored values that deny a table: grants, patterns, parameters of row policies, write rules and mandatory policies.</summary>
[Trait("Category", "Security")]
public sealed class RowFilterValueReportTests
{
    private static readonly TableMetadata Orders = Table("orders", ("id", "integer"), ("day", "date"), ("code", "varchar"));

    private static readonly TableMetadata Notes = Table("notes", ("id", "integer"), ("day", "varchar"));

    private static TableMetadata Table(string name, params (string Name, string Type)[] columns) => new()
    {
        Table = new Table { SchemaName = "main", TableName = name, SourceType = "PostgreSql", SourceName = "pg", IsActive = true },
        Identifier = new TableIdentifier("pg", "main", name),
        Columns = [.. columns.Select(c => new TableColumn { ColumnName = c.Name, DataType = c.Type })],
    };

    internal static RowFilterValueReport Report(IReadOnlyList<Consent> consents, IReadOnlyList<VirtualFilter> filters, params VirtualFilterAccessProfile[] profiles) => new(
        new InMemoryConsentRepository([.. consents]), new InMemoryTableMetadataRepository(Orders, Notes), new Policies(new VirtualFilterSnapshot(1, filters, profiles)), new StructuredFilterSqlBuilder());

    private static Consent Grant(TableMetadata table, ConsentEffect effect = ConsentEffect.Allow, params ConsentRowFilter[] filters) => new()
    {
        TableIdentifier = table.Identifier, Effect = effect, GranteeSid = new Sid("S-1-5-21-1"), ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(1), RowFilters = filters
    };

    private static ConsentRowFilter Filter(string column, string op, string json) => new() { ColumnName = column, Operator = op, ValueJson = json };

    private static VirtualFilter Policy(string name, string condition, params RowPolicyParameter[] parameters) => new()
    {
        Name = name, Source = "pg", Sql = $"from main.keys k where k.id = target.id and {condition}", SqlTargetColumns = ["id", "day"], Parameters = parameters, Status = FilterApprovalStatus.Active
    };

    [Fact]
    public async Task Every_kind_of_stored_value_is_judged_like_in_a_decision()
    {
        var fits = Grant(Orders, ConsentEffect.Allow, Filter("day", "GTE", "\"2024-10-01\""), Filter("code", "EQ", "5"));
        var misfit = Grant(Orders, ConsentEffect.Allow, Filter("day", "GTE", "\"soon\""));
        var deny = Grant(Orders, ConsentEffect.Deny, Filter("code", "EQ", "5"));
        var pattern = new Consent
        {
            ObjectPattern = "pg.main.*", Effect = ConsentEffect.Allow, GranteeSid = new Sid("S-1-5-21-1"), ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            RowFilters = [Filter("day", "EQ", "\"soon\"")]
        };
        var parameter = Policy("since", "target.day >= :day", new RowPolicyParameter("day", RowPolicyParameterType.String));
        GrantRowScopeEntry Entry(string day) => new("since", new Dictionary<string, JsonElement> { ["day"] = JsonSerializer.SerializeToElement(day) });
        var scoped = Grant(Orders);
        scoped.RowScope = [Entry("2024-10-01")];
        var scopedMisfit = Grant(Orders);
        scopedMisfit.RowScope = [Entry("soon")];
        var writer = Grant(Orders);
        writer.WriteRules = [new WriteRule(Guid.NewGuid(), WriteOperation.Delete, [], WriteRowScope.OwnRows, [Entry("soon")])];
        var profile = new VirtualFilterAccessProfile
        {
            Name = "p", GranteeType = GranteeType.User, GranteeSid = new Sid("S-1-5-21-1"), Scope = "pg.main.*", Status = FilterApprovalStatus.Active,
            Bindings = [new FilterBinding { FilterName = "good" }, new FilterBinding { FilterName = "bad" }]
        };

        var report = await Report(
            [fits, misfit, deny, pattern, scoped, scopedMisfit, writer],
            [parameter, Policy("good", "target.day >= '2024-10-01'"), Policy("bad", "target.day >= 'soon'")], profile).ReadAsync();

        report.Truncated.ShouldBeFalse();
        report.Items.ShouldBe(
            [
                new(RowFilterValueSource.Grant, misfit.Id.ToString(), "pg.main.orders", "day"),
                new(RowFilterValueSource.Grant, deny.Id.ToString(), "pg.main.orders", "code"),
                new(RowFilterValueSource.Grant, pattern.Id.ToString(), "pg.main.orders", "day"),
                new(RowFilterValueSource.GrantRowPolicy, scopedMisfit.Id.ToString(), "pg.main.orders", "day"),
                new(RowFilterValueSource.WriteRule, writer.Id.ToString(), "pg.main.orders", "day"),
                new(RowFilterValueSource.RowPolicy, "bad", "pg.main.orders", "day"),
            ],
            ignoreOrder: true);
    }

    private sealed class Policies(VirtualFilterSnapshot snapshot) : IVirtualFilterRepository
    {
        public Task<VirtualFilterSnapshot> LoadSnapshotAsync(CancellationToken ct = default) => Task.FromResult(snapshot);

        public Task<long> GetGenerationAsync(CancellationToken ct = default) => Task.FromResult(snapshot.Generation);

        public Task ApplyAsync(VirtualFilterChangeSet changes, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
