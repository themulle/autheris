namespace Autheris.Application.Identity.Validators;

using System;
using System.ComponentModel.DataAnnotations;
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
        foreach (var (realmId, config) in options.Realms)
        {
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
}
