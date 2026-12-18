namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// #1940: governance declared for one table in a Git-synced <c>*.api.yaml</c> (<c>tables.&lt;name&gt;</c> of <c>kind: http_apis</c>, or a
/// table of <c>kind: plugin</c>). Every member is optional; a null member leaves the stored value as it is.
/// </summary>
internal sealed record ParsedTableGovernance(
    string? Description,
    string? Owner,
    ProtectionClass? Classification,
    IReadOnlyDictionary<string, ParsedColumnGovernance>? Columns,
    IReadOnlyList<ParsedConsentEntry>? Consent)
{
    /// <summary>True when the declaration needs the governance role (anything except a description).</summary>
    public bool NeedsGovernanceRole => Owner is not null || Classification is not null || Columns is { Count: > 0 } || Consent is { Count: > 0 };
}

/// <summary>#1940: per-column governance (<c>columns.&lt;col&gt;</c>): protection class, PII flag and masking rule.</summary>
internal sealed record ParsedColumnGovernance(ProtectionClass? Classification, bool? Pii, MaskingRule? MaskingRule);

/// <summary>#1940: one <c>consent:</c> entry of a table; it becomes one policy of a declarative consent manifest.</summary>
internal sealed record ParsedConsentEntry(
    string GranteeType,
    string GranteeRef,
    string Effect,
    DateTimeOffset ValidUntil,
    string? Description);

/// <summary>#1940: one governance line of a sync plan or apply result (dry run and apply report the same lines).</summary>
/// <param name="Kind">description, owner, classification, columnClassification, pii, maskingRule or consent.</param>
/// <param name="Action">set, unchanged or a consent diff action (add, replace, update, unchanged, addAfterCreate).</param>
/// <param name="Target">The column or the consent grantee; null for table level lines.</param>
/// <param name="Value">The declared value (class name, rule type, owner group, effect and expiry); never a secret.</param>
public sealed record HttpApiSyncGovernanceItem(
    string Domain,
    string Schema,
    string Name,
    string Kind,
    string Action,
    string? Target = null,
    string? Value = null);
