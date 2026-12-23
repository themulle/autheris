namespace Autheris.Application.Identity.Attributes;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>The active consents that already exist on the table a saved attribute definition reads (at least one page is counted).</summary>
public sealed record AttributeSourceConsentReport(int ActiveConsents, bool MoreConsents)
{
    public static readonly AttributeSourceConsentReport None = new(0, false);

    /// <summary>
    /// The report for a saved attribute-table definition: new consents on its source table are refused, so consents that were stored
    /// before the definition existed are listed for review. Definitions of other providers, a table listed in
    /// <c>AllowAttributeSourceInCatalog</c> and a definition without a schema (the catalog table cannot be named) report none.
    /// </summary>
    public static async Task<AttributeSourceConsentReport> BuildAsync(
        CallerAttributeDefinition definition, CallerAttributeOptions options, IConsentRepository consents, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(consents);
        if (definition.Provider.Kind != CallerAttributeProviderBinding.AttributeTable ||
            !AttributeTableSpec.TryParse(definition.Provider.Config, out var spec, out _) ||
            string.IsNullOrWhiteSpace(spec!.Schema))
        {
            return None;
        }

        var table = new TableIdentifier(spec.DataSource, spec.Schema, spec.Table);
        var qualified = $"{table.Schema}.{table.TableName}";
        if (options.AllowAttributeSourceInCatalog.Any(a => string.Equals(a, qualified, StringComparison.OrdinalIgnoreCase)))
        {
            return None;
        }

        var page = await consents.GetConsentPageAsync(new ConsentPageQuery(Table: table, GrantKind: null, IncludePatternGrants: false), ct).ConfigureAwait(false);
        return new AttributeSourceConsentReport(page.Items.Count, page.NextAfterId is not null);
    }
}
