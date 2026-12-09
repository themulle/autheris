using Autheris.Application.Governance.Protection;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

namespace Autheris.Infrastructure.Persistence;

public sealed partial class GovernanceDomainStore
{
    private static string RequireBounded(string? raw, int maxLen, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(raw, paramName);
        var trimmed = raw.Trim();
        return trimmed.Length > maxLen || trimmed.Any(char.IsControl)
            ? throw new ArgumentException($"Value for '{paramName}' exceeds {maxLen} characters or contains control characters.", paramName)
            : trimmed;
    }

    private static string? NormalizeAndValidateContact(string? rawContact)
    {
        if (string.IsNullOrWhiteSpace(rawContact))
        {
            return null;
        }

        var contact = RequireBounded(rawContact, 256, nameof(GovernanceDomain.Contact));
        foreach (var dangerousScheme in DangerousContactSchemes)
        {
            if (contact.StartsWith(dangerousScheme, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("Contact must not use an unsafe URI scheme.", nameof(rawContact));
            }
        }

        if (Uri.TryCreate(contact, UriKind.Absolute, out var uri)
            && DangerousContactSchemes.Any(s => string.Equals(s[..^1], uri.Scheme, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("Contact must not use an unsafe URI scheme.", nameof(rawContact));
        }

        return contact;
    }

    private static GovernanceDomain NormalizeAndValidateDomain(GovernanceDomain d, int expectedVersion)
    {
        var name = RequireBounded(d.Name, 128, nameof(d.Name));
        var defaultClass = d.DefaultClass?.NormalizeOrConfidential();
        var visibility = d.Visibility.NormalizeOrOnRequest();
        if (d.Id == Guid.Empty)
        {
            if (expectedVersion == 0
                || !d.IsSystemUnassigned
                || !string.Equals(name, UnassignedName, StringComparison.Ordinal)
                || defaultClass != ProtectionClass.Confidential
                || visibility != CatalogVisibilityMode.OnRequest
                || d.OwnerGroupSid is not null)
            {
                throw new InvalidOperationException("System Unassigned domain invariants cannot be altered.");
            }
        }
        else if (d.IsSystemUnassigned || string.Equals(name, UnassignedName, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Non-system domains cannot use the reserved Unassigned identity or name.");
        }

        var ownerSid = string.IsNullOrWhiteSpace(d.OwnerGroupSid?.Value) ? null : RequireBounded(d.OwnerGroupSid.Value.Value, 184, nameof(d.OwnerGroupSid));
        return d with
        {
            Name = name,
            Description = string.IsNullOrWhiteSpace(d.Description) ? null : RequireBounded(d.Description, 1024, nameof(d.Description)),
            Contact = NormalizeAndValidateContact(d.Contact),
            OwnerGroupSid = ownerSid is null ? (Sid?)null : new Sid(ownerSid),
            DefaultClass = defaultClass,
            Visibility = visibility
        };
    }
}
