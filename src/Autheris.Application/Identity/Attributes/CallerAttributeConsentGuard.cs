namespace Autheris.Application.Identity.Attributes;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// The one implementation of <see cref="IConsentMaterializationGuard"/> (GOV-12). The registry and the table repository are resolved
/// lazily through factories because the governance repositories (which depend on this guard) are themselves the backing store of both.
/// </summary>
public sealed class CallerAttributeConsentGuard : IConsentMaterializationGuard
{
    private readonly Func<ICallerAttributeRegistry> _registry;
    private readonly Func<ITableMetadataRepository> _tables;
    private readonly CallerAttributeOptions _options;

    public CallerAttributeConsentGuard(
        Func<ICallerAttributeRegistry> registry, Func<ITableMetadataRepository> tables, IOptions<GatewayOptions> options)
    {
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _tables = tables ?? throw new ArgumentNullException(nameof(tables));
        _options = options?.Value?.CallerAttributes ?? new CallerAttributeOptions();
    }

    public ValueTask EnsureMayMaterializeAsync(TableIdentifier table, IReadOnlyList<ConsentRowFilter> filters, CancellationToken ct = default) =>
        EnsureAsync(table, filters, deny: false, ct);

    public ValueTask EnsureMayMaterializeAsync(Consent consent, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(consent);
        return EnsureAsync(consent.TableIdentifier, consent.RowFilters, consent.Effect == ConsentEffect.Deny, ct);
    }

    private async ValueTask EnsureAsync(TableIdentifier table, IReadOnlyList<ConsentRowFilter> filters, bool deny, CancellationToken ct)
    {
        filters ??= Array.Empty<ConsentRowFilter>();
        ConsentRowFilterAttributeValidator.ValidateShape(filters);
        bool hasAttribute = filters.Any(f => string.Equals(f.ValueSource, ConsentRowFilterAttributeValidator.UserAttributeSource, StringComparison.OrdinalIgnoreCase));

        // A registry that cannot be read throws here: nothing is stored when the A-10 rule cannot be evaluated (fail closed).
        var snapshot = _options.Enabled || hasAttribute ? await _registry().GetAsync(ct).ConfigureAwait(false) : CallerAttributeSnapshot.Empty;
        if (_options.Enabled && ConsentRowFilterAttributeValidator.IsAttributeSource(table, snapshot, _options))
        {
            throw new ConsentOnAttributeSourceException();
        }

        if (!hasAttribute && !filters.Any(ColumnTypedRowPolicies.IsLiteral))
        {
            return;
        }

        var metadata = await _tables().GetTableMetadataAsync(table, ct).ConfigureAwait(false);
        if (hasAttribute)
        {
            ConsentRowFilterAttributeValidator.ValidateAgainstRegistry(filters, snapshot, _options, metadata);
        }

        if (metadata is not null)
        {
            ColumnTypedRowPolicies.EnsureFits(filters, metadata, deny);
        }
    }
}
