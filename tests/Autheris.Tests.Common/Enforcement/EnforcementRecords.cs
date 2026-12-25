using System.Text.Json;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>Writes the generated policy as the governance records the product reads. The oracle never sees these records.</summary>
public static class EnforcementRecords
{
    /// <summary>The shared row policy that reads its keys inside the query.</summary>
    public const string LivePolicy = "cats_live";

    public static Consent Grant(TableMetadata metadata, Sid caller, FactGrant grant)
    {
        var consent = New(metadata, caller, ConsentEffect.Allow, [.. Facts.Columns.Select(c => Rule(c.Name, grant.Level(c.Name) switch
        {
            CellLevel.Clear => ColumnAccessLevel.Clear,
            CellLevel.Masked => ColumnAccessLevel.Mask,
            _ => ColumnAccessLevel.Deny,
        }))]);
        consent.RowFilters = [.. grant.Scope.Select(a => new ConsentRowFilter
        {
            ConsentId = consent.Id,
            TableColumnId = metadata.Columns.Single(c => c.ColumnName == a.Column).Id,
            ColumnName = a.Column,
            Operator = a.Op switch { Op.Eq => "EQ", Op.Ne => "NEQ", Op.Lt => "LT", Op.Ge => "GTE", Op.In => "IN", _ => throw new InvalidOperationException($"{a.Op} is no grant operator.") },
            ValueType = Facts.Column(a.Column).Type switch { FactType.Whole => "int", FactType.Number => "decimal", FactType.Date => "date", _ => "string" },
            ValueJson = GrantValue(a),
        })];
        if (grant.Policy)
        {
            consent.RowScope = [new GrantRowScopeEntry(LivePolicy, new Dictionary<string, JsonElement>())];
        }

        return consent;
    }

    private static string GrantValue(Atom atom)
    {
        var numeric = atom.Numbers || Facts.Column(atom.Column).Type is FactType.Whole or FactType.Number;
        var values = atom.Values.Select(v => numeric ? v : JsonSerializer.Serialize(v)).ToList();
        return atom.Op == Op.In ? $"[{string.Join(",", values)}]" : values[0];
    }

    public static Consent Deny(TableMetadata metadata, Sid caller, IEnumerable<string> columns) =>
        New(metadata, caller, ConsentEffect.Deny, [.. columns.Select(c => Rule(c, ColumnAccessLevel.Deny))]);

    public static Consent Unmask(TableMetadata metadata, Sid caller, IReadOnlyList<string> columns) => new()
    {
        TableId = metadata.Table.Id,
        TableIdentifier = metadata.Identifier,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = caller,
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        GrantKind = PermissionGrantKind.Unmask,
        TargetColumns = columns,
    };

    public static ConsentColumnRule Rule(string column, ColumnAccessLevel level) => new() { ColumnName = column, AccessLevel = level, Origin = ColumnRuleOrigin.Stated };

    public static Consent New(TableMetadata metadata, Sid caller, ConsentEffect effect, IReadOnlyList<ConsentColumnRule> rules) => new()
    {
        TableId = metadata.Table.Id,
        TableIdentifier = metadata.Identifier,
        Effect = effect,
        GranteeType = GranteeType.User,
        GranteeSid = caller,
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        ColumnRules = rules,
    };
}
