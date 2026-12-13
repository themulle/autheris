namespace Autheris.Domain.Options;

using System;
using System.Collections.Generic;

/// <summary>
/// Configuration for Federated Subgraphs &amp; Hot Chocolate Fusion execution (P7).
/// </summary>
public sealed class FederationOptions
{
    /// <summary>
    /// Enables Hot Chocolate Fusion federated GraphQL gateway execution.
    /// </summary>
    public bool Enabled { get; init; } = false;

    /// <summary>
    /// Enables Zero-Trust context forwarding (User SID, Tenant ID, Roles) to downstream subgraphs.
    /// </summary>
    public bool EnableZeroTrustContextForwarding { get; init; } = true;

    /// <summary>
    /// Cryptographic signing secret used for HMAC-SHA256 signing of forwarded Zero-Trust context headers (1.10).
    /// </summary>
    public string? SigningKey { get; init; }

    /// <summary>
    /// When enabled, context headers forwarded to downstream subgraphs are signed with HMAC-SHA256 to prevent header spoofing (1.10).
    /// </summary>
    public bool SignContextHeaders { get; init; } = true;

    /// <summary>
    /// Enables in-memory PII/sensitive column masking on aggregated subgraph response results.
    /// </summary>
    public bool EnableResultMasking { get; init; } = true;

    /// <summary>
    /// SR-L-12: explicit field classification overrides for federated results. Keys are <c>subgraph.type.field</c>
    /// (also <c>type.field</c> or just <c>field</c>; result trees carry no type information, so only the field segment is matched,
    /// case- and underscore-insensitively). Values are masking rule types (<c>REDACT</c>, <c>MASK_EMAIL</c>, <c>MASK_PHONE</c>,
    /// <c>MASK_IBAN</c>, <c>NULLIFY</c>, ...) or <c>NONE</c> to exempt a field. Entries take precedence over catalog and name heuristic.
    /// </summary>
    public Dictionary<string, string> FieldClassifications { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Governed subgraph types: GraphQL object type name to the catalog table its values come from. Every leaf field of a mapped type is
    /// authorized by the access decision point (transport <c>Federation</c>) for the caller, exactly like a read of that table: a denied
    /// table, a row-level restriction (it cannot be enforced on subgraph rows) or a failed decision returns no value; a denied column is
    /// null; a masked column is masked with the table's masking rule. A field maps to the column named in <c>Fields</c>, else to the
    /// table column of the same name (case-insensitive); a field without a column is redacted. No role changes this.
    /// </summary>
    public Dictionary<string, FederatedTypeMapping> TypeMappings { get; init; } = new(StringComparer.Ordinal);

    /// <summary>
    /// When the catalog classification cannot be loaded, mask all scalar result values except identifiers
    /// (<c>id</c>, <c>*Id</c>, <c>__typename</c>) instead of relying on the name heuristic alone (fail closed).
    /// Defaults to <c>true</c> so catalog outages never expose unmasked non-identifier scalars.
    /// </summary>
    public bool DefaultMaskUnknownSensitiveScalars { get; init; } = true;

    /// <summary>
    /// SR-L-12: lifetime in seconds of the per-tenant catalog classification cache used for federated masking.
    /// </summary>
    public int CatalogMaskingCacheSeconds { get; init; } = 60;

    /// <summary>
    /// Header name used to forward the authenticated caller SID or user identifier.
    /// </summary>
    public string SubjectHeaderName { get; init; } = "X-Gateway-Subject";

    /// <summary>
    /// Header name used to forward tenant isolation context.
    /// </summary>
    public string TenantHeaderName { get; init; } = "X-Tenant-ID";

    /// <summary>
    /// Header name used to forward caller roles.
    /// </summary>
    public string RolesHeaderName { get; init; } = "X-Gateway-Roles";

    /// <summary>
    /// Forward the original Authorization Bearer token downstream to subgraphs if present.
    /// Defaults to false (least privilege / token leakage prevention).
    /// </summary>
    public bool ForwardAuthorizationBearer { get; init; } = false;

    /// <summary>
    /// List of registered subgraph endpoints.
    /// </summary>
    public List<SubgraphEndpointOptions> Subgraphs { get; init; } = [];
}

/// <summary>
/// Configuration for a specific federated subgraph.
/// </summary>
public sealed class SubgraphEndpointOptions
{
    public string Name { get; init; } = string.Empty;
    public string Url { get; init; } = string.Empty;
    public int TimeoutSeconds { get; init; } = 30;

    /// <summary>
    /// Explicit opt-in to forward the client's raw Authorization Bearer token to this specific subgraph.
    /// Defaults to false. Never forwarded for MCP agent requests to prevent token exfiltration.
    /// </summary>
    public bool ForwardClientBearerToken { get; init; } = false;
}

/// <summary>Maps a subgraph object type to a governed catalog table.</summary>
public sealed class FederatedTypeMapping
{
    /// <summary>The catalog table as <c>domain.schema.table</c>.</summary>
    public string Table { get; init; } = string.Empty;

    /// <summary>Field name to column name, for fields whose name differs from the column (renamed or computed fields).</summary>
    public Dictionary<string, string> Fields { get; init; } = new(StringComparer.Ordinal);
}
