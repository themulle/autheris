namespace Autheris.Modules.DataProducts.Odcs;

using System;
using System.Collections.Generic;
using Autheris.Modules.DataProducts.Documents;

/// <summary>An ODCS data contract. Everything in it is untrusted input that passed the reader; nothing in it is applied yet.</summary>
public sealed record OdcsContract
{
    public required string ApiVersion { get; init; }

    public required string Id { get; init; }

    public required string Version { get; init; }

    public string? Name { get; init; }

    public string? Tenant { get; init; }

    public string? Domain { get; init; }

    public DocumentStatus? Status { get; init; }

    public IReadOnlyList<string> Tags { get; init; } = [];

    public OdcsDescription? Description { get; init; }

    public IReadOnlyList<OdcsServer> Servers { get; init; } = [];

    public IReadOnlyList<OdcsSchemaObject> Schema { get; init; } = [];

    public IReadOnlyList<DocumentSupportChannel> Support { get; init; } = [];

    public OdcsPrice? Price { get; init; }

    public IReadOnlyList<OdcsSlaProperty> SlaProperties { get; init; } = [];

    public IReadOnlyList<DocumentLink> AuthoritativeDefinitions { get; init; } = [];

    public DocumentContext? Context { get; init; }

    public DateTimeOffset? CreatedAt { get; init; }

    /// <summary>Controls from the custom properties at contract level.</summary>
    public AutherisControls Controls { get; init; } = AutherisControls.None;

    public IReadOnlyList<InformationalProperty> InformationalProperties { get; init; } = [];
}

public sealed record OdcsDescription(string? Purpose, string? Usage, string? Limitations);

/// <summary>A server entry. It is only ever used to match the configured environment; it never creates a connection.</summary>
public sealed record OdcsServer
{
    public string? Id { get; init; }

    public required string Name { get; init; }

    public required string Type { get; init; }

    public string? Environment { get; init; }

    public string? Description { get; init; }

    /// <summary>The type specific fields (host, port, database, schema and so on) as text, sorted by name.</summary>
    public IReadOnlyDictionary<string, string> Settings { get; init; } = new Dictionary<string, string>();
}

public sealed record OdcsSchemaObject
{
    public string? Id { get; init; }

    public required string Name { get; init; }

    /// <summary>The physical name; it wins over <see cref="Name"/> when set.</summary>
    public string? PhysicalName { get; init; }

    public string? PhysicalType { get; init; }

    public string? BusinessName { get; init; }

    public string? Description { get; init; }

    public string? DataGranularityDescription { get; init; }

    public bool Deprecated { get; init; }

    public IReadOnlyList<string> Tags { get; init; } = [];

    public IReadOnlyList<DocumentSynonym> Synonyms { get; init; } = [];

    public IReadOnlyList<OdcsProperty> Properties { get; init; } = [];

    public IReadOnlyList<OdcsRelationship> Relationships { get; init; } = [];

    public IReadOnlyList<OdcsQualityRule> Quality { get; init; } = [];

    public DocumentContext? Context { get; init; }

    /// <summary>Controls from the custom properties of the object (table level).</summary>
    public AutherisControls Controls { get; init; } = AutherisControls.None;

    public IReadOnlyList<InformationalProperty> InformationalProperties { get; init; } = [];
}

/// <summary>A property (column). Nested items of arrays and maps use the same shape with an empty name.</summary>
public sealed record OdcsProperty
{
    public string? Id { get; init; }

    public string Name { get; init; } = string.Empty;

    public string? PhysicalName { get; init; }

    public string? PhysicalType { get; init; }

    public string? LogicalType { get; init; }

    /// <summary>The logical type options as text, sorted by name.</summary>
    public IReadOnlyDictionary<string, string> LogicalTypeOptions { get; init; } = new Dictionary<string, string>();

    public string? BusinessName { get; init; }

    public string? Description { get; init; }

    public bool Deprecated { get; init; }

    public bool Required { get; init; }

    public bool Unique { get; init; }

    public bool PrimaryKey { get; init; }

    public int? PrimaryKeyPosition { get; init; }

    public bool Partitioned { get; init; }

    public int? PartitionKeyPosition { get; init; }

    public bool CriticalDataElement { get; init; }

    /// <summary><c>column</c>, <c>measure</c> or <c>dimension</c>.</summary>
    public string? SemanticType { get; init; }

    public DocumentClassification? Classification { get; init; }

    public IReadOnlyList<string> Tags { get; init; } = [];

    public IReadOnlyList<DocumentSynonym> Synonyms { get; init; } = [];

    public IReadOnlyList<OdcsProperty> Properties { get; init; } = [];

    /// <summary>The element definition of an array.</summary>
    public OdcsProperty? Items { get; init; }

    public OdcsProperty? MapKey { get; init; }

    public OdcsProperty? MapValue { get; init; }

    public IReadOnlyList<OdcsRelationship> Relationships { get; init; } = [];

    public IReadOnlyList<OdcsQualityRule> Quality { get; init; } = [];

    /// <summary>The masking rule asked for by <c>autheris_maskingRule</c>.</summary>
    public AutherisControls Controls { get; init; } = AutherisControls.None;

    public IReadOnlyList<InformationalProperty> InformationalProperties { get; init; } = [];
}

/// <summary>A foreign key relationship. Not executable until it has been approved.</summary>
public sealed record OdcsRelationship(string? Id, string Type, IReadOnlyList<string> From, IReadOnlyList<string> To);

/// <summary>An operator of a quality rule, for example <c>mustBeLessThan</c> with its value or values as text.</summary>
public sealed record OdcsQualityOperator(string Name, IReadOnlyList<string> Values);

/// <summary>
/// A quality rule. The text of a <c>sql</c> or <c>custom</c> rule is documentation: the gateway never executes it.
/// </summary>
public sealed record OdcsQualityRule
{
    public string? Id { get; init; }

    public string? Name { get; init; }

    public string? Description { get; init; }

    /// <summary><c>text</c>, <c>library</c>, <c>sql</c> or <c>custom</c>.</summary>
    public required string Type { get; init; }

    public string? Dimension { get; init; }

    public string? Severity { get; init; }

    public string? Metric { get; init; }

    public string? Rule { get; init; }

    /// <summary>The arguments of a library metric (for example its valid values) as JSON.</summary>
    public string? Arguments { get; init; }

    public string? Query { get; init; }

    public string? Engine { get; init; }

    public string? Implementation { get; init; }

    public string? Unit { get; init; }

    public string? Method { get; init; }

    public string? Schedule { get; init; }

    public string? Scheduler { get; init; }

    public string? BusinessImpact { get; init; }

    public IReadOnlyList<string> Tags { get; init; } = [];

    public IReadOnlyList<OdcsQualityOperator> Operators { get; init; } = [];

    /// <summary>True when <see cref="Severity"/> is <c>critical</c>.</summary>
    public bool IsCritical => string.Equals(Severity, "critical", StringComparison.OrdinalIgnoreCase);
}

public sealed record OdcsSlaProperty(string? Id, string Property, string? Value, string? Unit, string? Element, string? Driver, string? Description);

public sealed record OdcsPrice(decimal? Amount, string? Currency, string? Unit);

/// <summary>The result of reading a contract: the contract and what the reader noticed without acting on it.</summary>
public sealed record OdcsReadResult(OdcsContract Contract, IReadOnlyList<DocumentFinding> Findings);
