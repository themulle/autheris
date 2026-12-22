namespace Autheris.Modules.DataProducts.Odps;

using System;
using System.Collections.Generic;
using Autheris.Modules.DataProducts.Documents;

/// <summary>An ODPS data product document. Everything in it is untrusted input that passed the reader; nothing in it is applied yet.</summary>
public sealed record OdpsProduct
{
    public required string ApiVersion { get; init; }

    public required string Id { get; init; }

    public string? Name { get; init; }

    public string? Version { get; init; }

    public DocumentStatus? Status { get; init; }

    /// <summary>The <c>deprecated</c> flag (newest version only).</summary>
    public bool Deprecated { get; init; }

    public string? Domain { get; init; }

    public string? Type { get; init; }

    public string? Tenant { get; init; }

    public string? Purpose { get; init; }

    public string? Usage { get; init; }

    public string? Limitations { get; init; }

    public IReadOnlyList<string> Tags { get; init; } = [];

    public IReadOnlyList<DocumentSynonym> Synonyms { get; init; } = [];

    public IReadOnlyList<DocumentLink> AuthoritativeDefinitions { get; init; } = [];

    public IReadOnlyList<OdpsInputPort> InputPorts { get; init; } = [];

    public IReadOnlyList<OdpsOutputPort> OutputPorts { get; init; } = [];

    public IReadOnlyList<DocumentSupportChannel> Support { get; init; } = [];

    public DocumentContext? Context { get; init; }

    public DateTimeOffset? CreatedAt { get; init; }

    /// <summary>Controls from the custom properties of the product (<c>autheris_schema</c>, replacement and sunset).</summary>
    public AutherisControls Controls { get; init; } = AutherisControls.None;

    public IReadOnlyList<InformationalProperty> InformationalProperties { get; init; } = [];
}

/// <summary>An input port. It is a lineage hint that is compared with real lineage and never sets base objects.</summary>
public sealed record OdpsInputPort(string Name, string? Id, string? Version, string? ContractId, bool Deprecated);

public sealed record OdpsInputContract(string Id, string Version);

/// <summary>An output port; <see cref="ContractId"/> links it to a contract.</summary>
public sealed record OdpsOutputPort
{
    public required string Name { get; init; }

    public string? Id { get; init; }

    public string? Version { get; init; }

    public string? ContractId { get; init; }

    public string? Type { get; init; }

    public string? Description { get; init; }

    public bool Deprecated { get; init; }

    public IReadOnlyList<OdpsInputContract> InputContracts { get; init; } = [];

    public IReadOnlyList<string> Tags { get; init; } = [];

    public IReadOnlyList<DocumentSynonym> Synonyms { get; init; } = [];

    public DocumentContext? Context { get; init; }
}

/// <summary>The result of reading a product: the product and what the reader noticed without acting on it.</summary>
public sealed record OdpsReadResult(OdpsProduct Product, IReadOnlyList<DocumentFinding> Findings);
