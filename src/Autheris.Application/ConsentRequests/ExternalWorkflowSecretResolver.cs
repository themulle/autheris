namespace Autheris.Application.ConsentRequests;

using System;
using Autheris.Application.Webhooks;
using Autheris.Domain.Model;

/// <summary>
/// Shared secret resolution for external workflow systems: unprotects <c>enc:v1:</c> ciphertexts via
/// <see cref="IWebhookSecretProtector"/> and permits plaintext secrets only when explicitly enabled (Development)
/// and no protector is registered.
/// </summary>
internal static class ExternalWorkflowSecretResolver
{
    public static string? ResolveSecret(
        ExternalWorkflowSystem system,
        IWebhookSecretProtector? secretProtector,
        bool allowPlaintextSecret)
    {
        ArgumentNullException.ThrowIfNull(system);

        var stored = system.WebhookSecretProtected;
        if (string.IsNullOrEmpty(stored))
        {
            return null;
        }

        if (stored.StartsWith("enc:v1:", StringComparison.Ordinal))
        {
            if (secretProtector is null)
            {
                return null;
            }

            return secretProtector.Unprotect(system.TenantId, system.Id.ToString("D"), stored);
        }

        // A plaintext stored secret is only tolerated where explicitly allowed (Development) and no protector is registered.
        return secretProtector is null && allowPlaintextSecret ? stored : null;
    }
}
