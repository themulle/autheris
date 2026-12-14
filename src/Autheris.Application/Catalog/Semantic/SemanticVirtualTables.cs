namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The catalog identity of the virtual tables a semantic manifest import creates (#112 A1-4, 14/-15/-23). One place decides
/// what a virtual table is and how its schema is named, so the visibility engine, the metadata listing and the ingestion
/// service can never classify the same table differently.
/// </summary>
public static partial class SemanticVirtualTables
{
    /// <summary>The catalog domain only the ingestion service writes.</summary>
    public const string Domain = "semantic";

    /// <summary>The <c>DocumentationSource</c> the ingestion service sets (server-set marker).</summary>
    public const string SourceMarker = "dbt";

    /// <summary>The legacy domain id a fresh installation uses (<c>governance_domain.legacy_tenant_id</c> holds the former tenant id or this value).</summary>
    public const string DefaultLegacyDomainId = "default";

    [GeneratedRegex("^t_[0-9a-f]{16}$", RegexOptions.CultureInvariant)]
    private static partial Regex DomainSchemaPattern();

    private static volatile string _domainSchema = SchemaOf(DefaultLegacyDomainId);

    /// <summary>
    /// The schema of the virtual tables: <c>t_</c> plus the first 16 lower-case hex digits of SHA-256 of the stored legacy domain id. It is
    /// frozen so that object ids written before the single-domain conversion keep resolving.
    /// </summary>
    public static string DomainSchema() => _domainSchema;

    /// <summary>The frozen schema name of <paramref name="legacyDomainId"/>.</summary>
    public static string SchemaOf(string legacyDomainId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(legacyDomainId);
        return "t_" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(legacyDomainId)))[..16];
    }

    /// <summary>Applies the legacy domain id read from the governance store at startup (the only writer).</summary>
    public static void UseLegacyDomain(string legacyDomainId) => _domainSchema = SchemaOf(legacyDomainId);

    public static bool IsDomainSchemaName(string? schema) => schema is not null && DomainSchemaPattern().IsMatch(schema);

    /// <summary>The schema name the ingestion service uses.</summary>
    public static string SchemaFor() => DomainSchema();

    public static TableIdentifier IdentifierFor(string modelName) =>
        new(Domain, SchemaFor(), modelName);

    /// <summary>
    /// True for a table the ingestion service created: domain <c>semantic</c>, the server-set source marker and the domain schema. A real table that merely has a schema named like it is not one.
    /// </summary>
    public static bool IsVirtualTable(TableMetadata table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return IsVirtualIdentity(table.Identifier) &&
               string.Equals(table.Table?.DocumentationSource, SourceMarker, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Identity part of <see cref="IsVirtualTable"/> (for call sites that hold only the identifier).</summary>
    public static bool IsVirtualIdentity(TableIdentifier id) =>
        string.Equals(id.Domain, Domain, StringComparison.OrdinalIgnoreCase) &&
        IsDomainSchemaName(id.Schema);

    /// <summary>
    /// True for every identifier in the semantic catalog domain, well-formed or not. The visibility engine drops such a table unless it
    /// <see cref="BelongsToDomain"/> (a malformed or empty schema belongs to nobody: fail closed).
    /// </summary>
    public static bool IsInSemanticDomain(TableIdentifier id) => string.Equals(id.Domain, Domain, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// True when <paramref name="table"/> is a virtual table in the domain schema.
    /// </summary>
    public static bool BelongsToDomain(TableMetadata table)
    {
        ArgumentNullException.ThrowIfNull(table);
        if (!IsVirtualTable(table))
        {
            return false;
        }

        var expected = DomainSchema();
        return string.Equals(table.Identifier.Schema, expected, StringComparison.Ordinal) &&
               string.Equals(table.Table?.SchemaName, expected, StringComparison.Ordinal);
    }

    /// <summary>
    /// the persistence boundary of the catalog keeps the virtual-table namespace to the ingestion service. A table in the
    /// semantic domain must be a well-formed, marked virtual table, and no other table may use a domain-hash schema name.
    /// </summary>
    /// <exception cref="Autheris.Domain.Exceptions.GatewayInvalidQueryException">The identity is reserved for semantic virtual tables.</exception>
    public static void EnsureNamespaceRespected(TableMetadata table)
    {
        ArgumentNullException.ThrowIfNull(table);
        var reservedDomain = IsInSemanticDomain(table.Identifier);
        if ((reservedDomain && !IsVirtualTable(table)) || (!reservedDomain && IsDomainSchemaName(table.Identifier.Schema)))
        {
            throw new Autheris.Domain.Exceptions.GatewayInvalidQueryException("The table identity is reserved.", "RESERVED_TABLE_IDENTITY");
        }
    }
}
