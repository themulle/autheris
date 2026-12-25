namespace Autheris.Modules.DataProducts.Documents;

using System.Collections.Generic;

/// <summary>A link to an authoritative source. Stored for people to follow and never fetched.</summary>
public sealed record DocumentLink(string? Id, string Type, string Url, string? Description);

/// <summary>A support channel of a contract or product.</summary>
public sealed record DocumentSupportChannel(string? Id, string Channel, string? Url, string? Description, string? Tool, string? Scope, string? InvitationUrl);

/// <summary>An alternative name of an element.</summary>
public sealed record DocumentSynonym(string Text, string? Locale, string? Description);

/// <summary>A question that is part of the AI context of an element.</summary>
public sealed record DocumentVerifiedStatement(string? Id, string Question, string? Answer);

/// <summary>
/// Free text guidance for AI agents. It is untrusted text: it is stored and shown, and is never treated as an instruction by the gateway.
/// </summary>
public sealed record DocumentContext(string? Instructions, IReadOnlyList<DocumentVerifiedStatement> VerifiedStatements, IReadOnlyList<string> Constraints);
