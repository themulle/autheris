namespace Autheris.Modules.DataProducts.Documents;

using System;
using System.Collections.Generic;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>The enforcement mode a document can ask for. Turning enforcement off is not expressible in a document.</summary>
public enum DocumentEnforcement
{
    Warn,
    Block,
}

/// <summary>A declared <c>autheris_nonPersonal</c> value with the reason that must accompany it. The reason is sanitized and shown to the reviewer.</summary>
public sealed record NonPersonalDeclaration(bool Value, string Reason);

/// <summary>A declared hierarchy: a name and its levels from the coarsest to the finest.</summary>
public sealed record HierarchyDeclaration(string Name, IReadOnlyList<string> Levels);

/// <summary>A custom property of another organisation that the operator listed. Stored and never interpreted.</summary>
public sealed record InformationalProperty(string Key, string Value);

/// <summary>
/// The Autheris controls found in the custom properties of one element. Only what the allowlist defines can appear here; every other
/// <c>autheris_</c> key rejects the document. A document asks for these values; whether a value is applied directly or becomes a
/// proposal is decided by the plan, never by the reader.
/// </summary>
public sealed record AutherisControls
{
    public static readonly AutherisControls None = new();

    /// <summary>The protection class of a table (<c>autheris_protectionClass</c>).</summary>
    public ProtectionClass? ProtectionClass { get; init; }

    /// <summary>The protection class of a column that differs from its table (<c>autheris_columnProtectionClass</c>).</summary>
    public ProtectionClass? ColumnProtectionClass { get; init; }

    public int? MinGroupSize { get; init; }

    public NonPersonalDeclaration? NonPersonal { get; init; }

    public IReadOnlyList<string> RequiredFilterColumns { get; init; } = [];

    public string? MaskingRule { get; init; }

    public DocumentEnforcement? Enforcement { get; init; }

    public int? ResultMaxAgeMinutes { get; init; }

    public string? ObjectKind { get; init; }

    public IReadOnlyList<string> Indexes { get; init; } = [];

    public string? LogicalTable { get; init; }

    /// <summary>What the table is among the copies of its logical table (<c>autheris_tableRole</c>).</summary>
    public GlossaryTableRole? TableRole { get; init; }

    /// <summary>The main copy of the logical table (<c>autheris_mainTable</c>), as <c>schema.table</c> or a table of the same schema.</summary>
    public string? MainTable { get; init; }

    /// <summary>The ids of the glossary terms the table or column stands for (<c>autheris_terms</c>).</summary>
    public IReadOnlyList<string> Terms { get; init; } = [];

    public IReadOnlyList<HierarchyDeclaration> Hierarchies { get; init; } = [];

    /// <summary>The schema of the product a data product document describes (<c>autheris_schema</c>).</summary>
    public string? ProductSchema { get; init; }

    /// <summary>The replacement product as <c>schema.name</c>.</summary>
    public string? ReplacementProduct { get; init; }

    public DateTimeOffset? SunsetAt { get; init; }
}

/// <summary>The controls and the informational properties read from one <c>customProperties</c> list.</summary>
public sealed record CustomPropertySet(AutherisControls Controls, IReadOnlyList<InformationalProperty> Informational)
{
    public static readonly CustomPropertySet Empty = new(AutherisControls.None, []);
}
