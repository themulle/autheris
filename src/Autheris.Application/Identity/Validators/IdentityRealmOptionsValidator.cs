namespace Autheris.Application.Identity.Validators;

using System;
using System.ComponentModel.DataAnnotations;
using Autheris.Domain.Identity;
using Autheris.Domain.Options.Security;
using Microsoft.Extensions.Options;

public sealed class IdentityRealmOptionsValidator : IValidateOptions<IdentityRealmsOptions>
{
    public ValidateOptionsResult Validate(string? name, IdentityRealmsOptions options)
    {
        if (options == null) return ValidateOptionsResult.Fail("Options are null.");
        try
        {
            Validate(options);
            return ValidateOptionsResult.Success;
        }
        catch (ValidationException ex)
        {
            return ValidateOptionsResult.Fail(ex.Message);
        }
    }

    public static void Validate(IdentityRealmsOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ValidateAudienceMix(options);
        foreach (var (realmId, config) in options.Realms)
        {
            ValidateAdmission(realmId, config.Admission);

            if (config.Scim is not null)
            {
                if (config.Scim.MaxSyncAgeMinutes is < ScimRealmSecretOptions.MinMaxSyncAgeMinutes or > ScimRealmSecretOptions.MaxMaxSyncAgeMinutes)
                {
                    throw new ValidationException(
                        $"Authentication:Realms:Realms:{realmId}:Scim:MaxSyncAgeMinutes must be between {ScimRealmSecretOptions.MinMaxSyncAgeMinutes} and {ScimRealmSecretOptions.MaxMaxSyncAgeMinutes}.");
                }

                if (!Enum.IsDefined(config.Scim.StaleSyncBehavior))
                {
                    throw new ValidationException(
                        $"Authentication:Realms:Realms:{realmId}:Scim:StaleSyncBehavior is invalid.");
                }
            }

            foreach (var roleName in config.AllowedGatewayRoles ?? [])
            {
                if (!SubjectRoleMapper.TryParseRoleName(roleName, out _))
                {
                    throw new ValidationException(
                        $"Authentication:Realms:Realms:{realmId}:AllowedGatewayRoles contains an unknown, removed, or numeric gateway role name '{roleName}'.");
                }
            }

            if (config.SubjectRoles != null)
            {
                for (var i = 0; i < config.SubjectRoles.Count; i++)
                {
                    var entryRoles = config.SubjectRoles[i]?.Roles;
                    if (entryRoles == null)
                    {
                        continue;
                    }

                    foreach (var entryRole in entryRoles)
                    {
                        if (!SubjectRoleMapper.TryParseRoleName(entryRole, out _))
                        {
                            throw new ValidationException(
                                $"Authentication:Realms:Realms:{realmId}:SubjectRoles:{i}:Roles contains an unknown, removed, or numeric gateway role name '{entryRole}'.");
                        }
                    }
                }
            }
        }
    }

    /// <summary>
    /// A workforce realm and a customer realm share the single governance domain, so configuring both needs the explicit
    /// <see cref="IdentityRealmsOptions.AllowMixedAudiences"/> opt-in.
    /// </summary>
    private static void ValidateAudienceMix(IdentityRealmsOptions options)
    {
        if (options.AllowMixedAudiences)
        {
            return;
        }

        string? workforceRealm = null;
        string? customerRealm = null;
        foreach (var (realmId, config) in options.Realms)
        {
            if (IsCustomerRealm(config.Kind))
            {
                customerRealm ??= realmId;
            }
            else if (IsWorkforceRealm(realmId, config.Kind))
            {
                workforceRealm ??= realmId;
            }
        }

        if (workforceRealm is not null && customerRealm is not null)
        {
            throw new ValidationException(
                $"Authentication:Realms:Realms:{workforceRealm} (workforce) and Authentication:Realms:Realms:{customerRealm} (customer) would share the single governance domain. Set Authentication:Realms:AllowMixedAudiences=true to allow this explicitly.");
        }
    }

    private static bool IsCustomerRealm(IdentityRealmKind kind) =>
        kind is IdentityRealmKind.EntraExternalId or IdentityRealmKind.AzureAdB2C or IdentityRealmKind.Customer;

    private static bool IsWorkforceRealm(string realmId, IdentityRealmKind kind) =>
        kind is IdentityRealmKind.EntraWorkforce or IdentityRealmKind.Adfs or IdentityRealmKind.Kerberos ||
        string.Equals(realmId, "workforce-entra", StringComparison.OrdinalIgnoreCase);

    private static void ValidateAdmission(string realmId, RealmAdmissionOptions? admission)
    {
        if (admission is null)
        {
            return;
        }

        var values = admission.AllowedValues ?? [];
        if (string.IsNullOrWhiteSpace(admission.ClaimName))
        {
            if (values.Count > 0)
            {
                throw new ValidationException(
                    $"Authentication:Realms:Realms:{realmId}:Admission:AllowedValues is set without Admission:ClaimName.");
            }

            return;
        }

        if (!string.Equals(admission.ClaimName, admission.ClaimName.Trim(), StringComparison.Ordinal))
        {
            throw new ValidationException(
                $"Authentication:Realms:Realms:{realmId}:Admission:ClaimName must not have leading or trailing whitespace.");
        }

        if (values.Count == 0)
        {
            throw new ValidationException(
                $"Authentication:Realms:Realms:{realmId}:Admission:AllowedValues must list at least one value when Admission:ClaimName is set.");
        }

        foreach (var value in values)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ValidationException(
                    $"Authentication:Realms:Realms:{realmId}:Admission:AllowedValues must not contain empty values.");
            }
        }
    }
}
