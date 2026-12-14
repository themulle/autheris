using Autheris.Domain.Model;
using Autheris.Domain.Options;
using HotChocolate.Types;

namespace Autheris.GraphQL.Catalog;

// Issue #254: which catalog tables the schema contains; issue #1872: NoCatalogTables switches the catalog schema off.
public sealed partial class CatalogGraphQlTypeModule
{
    private Func<TableMetadata, bool>? GetPartitionFilter()
    {
        if (_graphQlOptions.SchemaPartitioning == GraphQlSchemaPartitioningMode.None)
        {
            return null;
        }

        if (_graphQlOptions.SchemaPartitioning == GraphQlSchemaPartitioningMode.NoCatalogTables)
        {
            // Issue #1872: never built with this mode; fail-closed should any path still ask for the filter.
            return static _ => false;
        }

        if (_graphQlOptions.SchemaPartitioning == GraphQlSchemaPartitioningMode.ByConsentScope)
        {
            var allowedDomains = new HashSet<string>(_graphQlOptions.PartitionAllowedDomains, StringComparer.OrdinalIgnoreCase);
            var allowedScopes = new HashSet<string>(_graphQlOptions.PartitionAllowedConsentScopes, StringComparer.OrdinalIgnoreCase);

            return meta =>
            {
                if (allowedDomains.Count > 0 && allowedDomains.Contains(meta.Identifier.Domain))
                {
                    return true;
                }
                if (allowedScopes.Count > 0 && meta.Table?.Tags != null && meta.Table.Tags.Any(s => allowedScopes.Contains(s)))
                {
                    return true;
                }
                return false;
            };
        }

        if (_graphQlOptions.SchemaPartitioning == GraphQlSchemaPartitioningMode.ByPermissionTier)
        {
            var allowedDomains = new HashSet<string>(_graphQlOptions.PartitionAllowedDomains, StringComparer.OrdinalIgnoreCase);
            return meta => allowedDomains.Count == 0 || allowedDomains.Contains(meta.Identifier.Domain);
        }

        return null;
    }

    private List<ITypeSystemMember> CreateDisabledTypes()
    {
        Volatile.Write(ref _lastBuiltTables, 0);
        Volatile.Write(ref _lastBuiltOmitted, 0);
        var now = _timeProvider.GetTimestamp();
        return CreateTypes(CatalogSchemaModel.Empty, [], now, now);
    }
}
