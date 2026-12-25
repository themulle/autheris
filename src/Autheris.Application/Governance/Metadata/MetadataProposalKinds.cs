namespace Autheris.Application.Governance.Metadata;

using System;
using Autheris.Application.Catalog.Services;

/// <summary>The kinds of change a proposal can ask for (<see cref="MetadataProposal.ChangeKind"/>).</summary>
public static class MetadataProposalKinds
{
    public const string TableDisplayName = "table.displayName";
    public const string TableDescription = "table.description";
    public const string TableSearchTerms = "table.searchTerms";
    public const string TableGranularity = "table.granularity";
    public const string TableTerms = "table.terms";
    public const string TableLogicalTable = "table.logicalTable";
    public const string TableRole = "table.tableRole";
    public const string TableMainTable = "table.mainTable";
    public const string TableRelation = "table.relation";
    public const string TableProtectionClass = "table.protectionClass";
    public const string TableMinGroupSize = "table.minGroupSize";
    public const string TableNonPersonal = "table.nonPersonal";
    public const string TableRequiredFilterColumns = "table.requiredFilterColumns";
    public const string ColumnDisplayName = "column.displayName";
    public const string ColumnDescription = "column.description";
    public const string ColumnSearchTerms = "column.searchTerms";
    public const string ColumnTerms = "column.terms";
    public const string ColumnClassification = "column.classification";
    public const string ColumnProtectionClass = "column.protectionClass";
    public const string ColumnMaskingRule = "column.maskingRule";
    public const string ContractStatus = "contract.status";
    public const string ContractEnforcement = "contract.enforcement";
    public const string ContractResultMaxAge = "contract.resultMaxAgeMinutes";

    /// <summary>Followed by the id of an assertion; the values are its definitions (<see cref="Contracts.AssertionDefinition"/>).</summary>
    public const string AssertionPrefix = "assertion.";

    /// <summary>The catalog text a kind sets, or null for a kind that is not a text.</summary>
    public static ReviewedText? TextOf(string changeKind) => changeKind switch
    {
        TableDisplayName or ColumnDisplayName => ReviewedText.DisplayName,
        TableDescription or ColumnDescription => ReviewedText.Description,
        TableSearchTerms or ColumnSearchTerms => ReviewedText.SearchTerms,
        TableGranularity => ReviewedText.Granularity,
        TableTerms or ColumnTerms => ReviewedText.Terms,
        TableLogicalTable => ReviewedText.LogicalTable,
        TableRole => ReviewedText.TableRole,
        TableMainTable => ReviewedText.MainTable,
        _ => null,
    };

    /// <summary>
    /// True for the kinds a bulk approval covers: texts, glossary bindings and relationships, which never change what a caller may read. Every other kind changes a control
    /// or a contract and is approved one by one.
    /// </summary>
    public static bool AllowsBulkApproval(string changeKind) => changeKind == TableRelation || TextOf(changeKind) is not null;

    /// <summary>The field as a change kind. A longer field (it holds the id of an assertion) keeps its start and gets a hash, so two of them stay distinct.</summary>
    public static string Of(string field)
    {
        ArgumentNullException.ThrowIfNull(field);
        return field.Length <= MetadataProposal.MaxChangeKindLength
            ? field
            : string.Concat(field.AsSpan(0, MetadataProposal.MaxChangeKindLength - 17), "~", MetadataStateHash.Compute(field).AsSpan(0, 16));
    }
}
