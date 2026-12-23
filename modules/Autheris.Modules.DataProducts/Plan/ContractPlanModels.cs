namespace Autheris.Modules.DataProducts.Plan;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Common;
using Autheris.Modules.DataProducts.Odcs;

/// <summary>What the plan does with one item. <see cref="Propose"/> needs a second person; <see cref="Reject"/> refuses the request.</summary>
public enum PlanAction
{
    Apply,
    Propose,
    Unchanged,
    Reject,
    Ignored,
}

/// <summary>Reason codes of plan items. They are codes, never text of the document.</summary>
public static class PlanReasons
{
    public const string New = "NEW";
    public const string Changed = "CHANGED";
    public const string Same = "SAME";
    public const string Raised = "RAISED";
    public const string Lowered = "LOWERED";
    public const string Added = "ADDED";
    public const string RemovalNeedsReview = "REMOVAL_NEEDS_REVIEW";
    public const string AlwaysReviewed = "ALWAYS_REVIEWED";
    public const string StateUnknown = "STATE_UNKNOWN";
    public const string ManualWins = "MANUAL_WINS";
    public const string PublicKeepsCategory = "PUBLIC_KEEPS_CATEGORY";
    public const string UnknownTable = "UNKNOWN_TABLE";
    public const string AmbiguousTable = "AMBIGUOUS_TABLE";
    public const string DuplicateTable = "DUPLICATE_TABLE";
    public const string ColumnNotInTable = "COLUMN_NOT_IN_TABLE";
    public const string ColumnNotInContract = "COLUMN_NOT_IN_CONTRACT";
    public const string EnvironmentNotConfigured = "ENVIRONMENT_NOT_CONFIGURED";
    public const string ServerNotMatched = "SERVER_NOT_MATCHED";
    public const string ServerAmbiguous = "SERVER_AMBIGUOUS";
    public const string RetiredNeedsReview = "RETIRED_NEEDS_REVIEW";
    public const string SeverityLowered = "SEVERITY_LOWERED";
}

/// <summary>One line of a plan: where, what and why. Values are the text of the old and new state, never rule or file content beyond the value itself.</summary>
public sealed record PlanItem(string Table, string? Column, PlanAction Action, string Field, string? OldValue, string? NewValue, string ReasonCode);

/// <summary>
/// The plan of an import: sorted items and the hash that binds a later apply to exactly this plan. The text and the hash hold no timestamps and
/// no run identity, so equal input and equal state give equal output.
/// </summary>
public sealed class ContractPlan
{
    public const string FormatVersion = "contract-plan-v1";

    public ContractPlan(IEnumerable<PlanItem> items, int documentCount, ContractTarget[]? targets = null)
    {
        Targets = [.. targets ?? []];
        Items = [.. items
            .OrderBy(i => i.Table, StringComparer.Ordinal)
            .ThenBy(i => i.Column ?? string.Empty, StringComparer.Ordinal)
            .ThenBy(i => i.Field, StringComparer.Ordinal)
            .ThenBy(i => i.Action)
            .ThenBy(i => i.NewValue ?? string.Empty, StringComparer.Ordinal)];
        DocumentCount = documentCount;
        CanonicalText = Render();
        PlanHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(CanonicalText)));
    }

    public IReadOnlyList<PlanItem> Items { get; }

    /// <summary>What the apply needs besides the items: the documents, the tables and the stored contracts the plan was built from. Not part of the text or the hash.</summary>
    public IReadOnlyList<ContractTarget> Targets { get; }

    /// <summary>The items of one table (the table key as the items name it).</summary>
    public IReadOnlyList<PlanItem> ItemsOf(string tableKey) => [.. Items.Where(i => string.Equals(i.Table, tableKey, StringComparison.Ordinal))];

    public int DocumentCount { get; }

    /// <summary>One line per item, escaped, preceded by a header with the format and counts.</summary>
    public string CanonicalText { get; }

    public string PlanHash { get; }

    public bool HasRejections => Items.Any(i => i.Action == PlanAction.Reject);

    public bool HasProposals => Items.Any(i => i.Action == PlanAction.Propose);

    private string Render()
    {
        var sb = new StringBuilder();
        sb.Append(FormatVersion).Append(" documents=").Append(DocumentCount).Append(" items=").Append(Items.Count).Append('\n');
        foreach (var item in Items)
        {
            sb.Append(Escape(item.Table)).Append('|')
                .Append(Escape(item.Column)).Append('|')
                .Append(item.Action.ToString().ToUpperInvariant()).Append('|')
                .Append(Escape(item.Field)).Append('|')
                .Append(Escape(item.OldValue)).Append('|')
                .Append(Escape(item.NewValue)).Append('|')
                .Append(Escape(item.ReasonCode)).Append('\n');
        }

        return sb.ToString();
    }

    private static string Escape(string? value) => value is null
        ? "~"
        : value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("|", "\\|", StringComparison.Ordinal)
            .Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal).Replace("~", "\\~", StringComparison.Ordinal);
}

/// <summary>The inputs of one table of the plan: the document and its object, the resolved table, the stored contract and the assertions the rules stand for.</summary>
public sealed record ContractTarget(
    OdcsContract Document,
    OdcsSchemaObject SchemaObject,
    ResolvedTable Table,
    string Key,
    StoredContract? Existing,
    IReadOnlyDictionary<string, StoredAssertion> Assertions);

/// <summary>A column of a catalog table with the controls an import compares against. A null value means "not known".</summary>
public sealed record ResolvedColumn(string Name, string? Classification, bool ClassificationIsManual, string? MaskingRule);

/// <summary>A catalog table with its current controls. A null control means that its current value is not known, so a request for it is proposed.</summary>
public sealed record ResolvedTable(
    TableIdentifier Table,
    IReadOnlyList<ResolvedColumn> Columns,
    string? ProtectionClass,
    int? MinGroupSize,
    bool? NonPersonal,
    string[]? RequiredFilterColumns);

/// <summary>The answer of a table lookup: none, one, or more than one table (then the import cannot tell which is meant).</summary>
public sealed record TableLookup(ResolvedTable? Table, bool Ambiguous)
{
    public static TableLookup NotFound { get; } = new(null, false);

    public static TableLookup Many { get; } = new(null, true);
}

/// <summary>What a plan reads. Nothing here writes.</summary>
public interface IContractPlanState
{
    Task<TableLookup> ResolveTableAsync(string? schemaName, string tableName, CancellationToken ct);

    Task<StoredContract?> FindContractAsync(string tableKey, CancellationToken ct);
}
