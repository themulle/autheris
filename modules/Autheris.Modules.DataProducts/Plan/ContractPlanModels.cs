namespace Autheris.Modules.DataProducts.Plan;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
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
    /// <summary>A retired document for a table without a contract.</summary>
    public const string RetiredNotCreated = "RETIRED_NOT_CREATED";
    public const string SeverityLowered = "SEVERITY_LOWERED";

    /// <summary>The definition of a critical rule differs from the stored one. Whether it is stricter cannot be told, so a second person decides.</summary>
    public const string CriticalRuleChanged = "CRITICAL_RULE_CHANGED";

    /// <summary>The contract has a rule the document does not name. An import never removes one.</summary>
    public const string RuleNotInDocument = "RULE_NOT_IN_DOCUMENT";

    /// <summary>The table has an active contract from another source document. That contract is deprecated or retired first.</summary>
    public const string TableHasActiveContract = "TABLE_HAS_ACTIVE_CONTRACT";

    /// <summary>The target of a relationship does not exist or is not visible to the caller. The two cases give the same answer.</summary>
    public const string RelationTargetNotAvailable = "RELATION_TARGET_NOT_AVAILABLE";

    /// <summary>The reference points outside the contract, or its keys are not a valid pair list.</summary>
    public const string RelationNotSupported = "RELATION_NOT_SUPPORTED";
}

/// <summary>One line of a plan: where, what and why. Values are the text of the old and new state, never rule or file content beyond the value itself.</summary>
public sealed record PlanItem(string Table, string? Column, PlanAction Action, string Field, string? OldValue, string? NewValue, string ReasonCode)
{
    /// <summary>The position of the document in the request.</summary>
    public int Document { get; init; }

    /// <summary>The place in the document that asked for the item, for example <c>$.schema[0].properties[2]</c>. Not part of the plan text or the hash.</summary>
    public string Path { get; init; } = "$";

    /// <summary>The reason the document gives for the change, where it must give one. Part of the plan text, the hash and the proposal.</summary>
    public string? Justification { get; init; }

    /// <summary>True for a protection control of a table or column: it is planned, but no write path applies it yet.</summary>
    public bool IsUnappliedControl => Action == PlanAction.Apply && IsControl(Field);

    /// <summary>True when the old value is catalog text. It is part of the plan hash and of the proposal, and is not shown to the caller of the import.</summary>
    public bool HasCatalogText => MetadataProposalKinds.TextOf(Field) is not null;

    internal static bool IsControl(string field) => field.StartsWith("table.", StringComparison.Ordinal) || field.StartsWith("column.", StringComparison.Ordinal);
}

/// <summary>The fields of the catalog metadata a plan proposes. They are never applied directly.</summary>
public static class PlanFields
{
    public const string TableDisplayName = MetadataProposalKinds.TableDisplayName;
    public const string TableDescription = MetadataProposalKinds.TableDescription;
    public const string TableSearchTerms = MetadataProposalKinds.TableSearchTerms;
    public const string TableGranularity = MetadataProposalKinds.TableGranularity;
    public const string TableTerms = MetadataProposalKinds.TableTerms;
    public const string TableLogicalTable = MetadataProposalKinds.TableLogicalTable;
    public const string TableRole = MetadataProposalKinds.TableRole;
    public const string TableMainTable = MetadataProposalKinds.TableMainTable;
    public const string TableRelation = MetadataProposalKinds.TableRelation;
    public const string ColumnDisplayName = MetadataProposalKinds.ColumnDisplayName;
    public const string ColumnDescription = MetadataProposalKinds.ColumnDescription;
    public const string ColumnSearchTerms = MetadataProposalKinds.ColumnSearchTerms;
    public const string ColumnTerms = MetadataProposalKinds.ColumnTerms;
}

/// <summary>
/// The plan of an import: sorted items and the hash that binds a later apply to exactly this plan. The text and the hash hold no timestamps and
/// no run identity, so equal input and equal state give equal output.
/// </summary>
public sealed class ContractPlan
{
    private readonly ILookup<string, PlanItem> _byTable;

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
        _byTable = Items.ToLookup(i => i.Table, StringComparer.Ordinal);
        DocumentCount = documentCount;
        CanonicalText = Render();
        PlanHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(CanonicalText)));
    }

    public IReadOnlyList<PlanItem> Items { get; }

    /// <summary>What the apply needs besides the items: the documents, the tables and the stored contracts the plan was built from. Not part of the text or the hash.</summary>
    public IReadOnlyList<ContractTarget> Targets { get; }

    /// <summary>The items of one table (the table key as the items name it).</summary>
    public IEnumerable<PlanItem> ItemsOf(string tableKey) => _byTable[tableKey];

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
                .Append(Escape(item.ReasonCode));
            if (item.Justification is not null)
            {
                sb.Append('|').Append(Escape(item.Justification));
            }

            sb.Append('\n');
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
public sealed record ResolvedColumn(string Name, string? Classification, bool ClassificationIsManual, string? MaskingRule)
{
    /// <summary>The effective protection class: the class of the column, or the one of its table.</summary>
    public string? ProtectionClass { get; init; }

    public CatalogTexts Texts { get; init; } = CatalogTexts.None;
}

/// <summary>The current texts of a table or column. <paramref name="SearchTerms"/> is the JSON array the catalog keeps, or null.</summary>
public sealed record CatalogTexts(string? DisplayName, string? Description, string? SearchTerms, string? Granularity = null)
{
    public static readonly CatalogTexts None = new(null, null, null);

    /// <summary>The bound glossary terms as the JSON array the catalog keeps, or null.</summary>
    public string? Terms { get; init; }

    public string? LogicalTable { get; init; }

    public string? TableRole { get; init; }

    public string? MainTable { get; init; }
}

/// <summary>A catalog table with its current controls. A null control means that its current value is not known, so a request for it is proposed.</summary>
public sealed record ResolvedTable(
    TableIdentifier Table,
    IReadOnlyList<ResolvedColumn> Columns,
    string? ProtectionClass,
    int? MinGroupSize,
    bool? NonPersonal,
    string[]? RequiredFilterColumns)
{
    public CatalogTexts Texts { get; init; } = CatalogTexts.None;
}

/// <summary>The answer of a table lookup: none, one, or more than one table (then the import cannot tell which is meant).</summary>
public sealed record TableLookup(ResolvedTable? Table, bool Ambiguous)
{
    public static TableLookup NotFound { get; } = new(null, false);

    public static TableLookup Many { get; } = new(null, true);
}

/// <summary>What a plan reads. Nothing here writes.</summary>
public interface IContractPlanState
{
    /// <summary>
    /// The tables of a schema with the given names (any case). A name without a table is absent. With <paramref name="dataSource"/> only the tables of that
    /// data source count.
    /// </summary>
    Task<IReadOnlyDictionary<string, TableLookup>> ResolveTablesAsync(string? dataSource, string? schemaName, IReadOnlySet<string> tableNames, CancellationToken ct);

    /// <summary>The stored contracts of the given table keys. A key without a contract is absent.</summary>
    Task<IReadOnlyDictionary<string, StoredContract>> FindContractsAsync(IReadOnlyCollection<string> tableKeys, CancellationToken ct);

    /// <summary>Every declared relation of the catalog.</summary>
    Task<IReadOnlyList<TableRelation>> ListRelationsAsync(CancellationToken ct);
}

/// <summary>
/// The columns the caller of an import sees on each of the candidates. A table the caller may not discover is absent, exactly like a table that does
/// not exist.
/// </summary>
public delegate ValueTask<IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>> VisibleColumnsReader(IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct);

/// <summary>The environment an import is planned for, with the data sources its servers stand for.</summary>
public sealed record PlanEnvironment(string Name)
{
    /// <summary>Data source name per server id, server name or database.</summary>
    public IReadOnlyDictionary<string, string> DataSources { get; init; } = new Dictionary<string, string>();

    /// <summary>
    /// The data source <paramref name="server"/> is mapped to: by its id, else by its name, else by its database or catalog. Null without a mapping;
    /// nothing is derived from similar names.
    /// </summary>
    public string? DataSourceOf(OdcsServer server)
    {
        ArgumentNullException.ThrowIfNull(server);
        string?[] keys = [server.Id, server.Name, server.Settings.GetValueOrDefault("database"), server.Settings.GetValueOrDefault("catalog")];
        return keys.Where(k => !string.IsNullOrEmpty(k)).Select(k => DataSources.GetValueOrDefault(k!)).FirstOrDefault(d => d is not null);
    }
}

/// <summary>A contract to plan with its position in the request.</summary>
public sealed record PlanDocument(int Index, OdcsContract Contract);
