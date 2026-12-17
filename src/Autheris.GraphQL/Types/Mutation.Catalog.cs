using System;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using HotChocolate;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Autheris.GraphQL.Types;

public sealed partial class Mutation
{
    public async Task<bool> ReloadSchemaAsync(
        [Service] IEventBus eventBus = default!,
        [Service] IHttpContextAccessor httpContextAccessor = default!,
        [Service] Autheris.Application.Common.Interfaces.IAuditLogRepository auditLog = default!,
        [Service] Autheris.Application.Audit.IAuditWriter? auditWriter = null,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        CancellationToken ct = default)
    {
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        if (principal.Identity?.IsAuthenticated != true)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("Authentication is required.")
                .Build());
        }

        // GQL-08: the reload is a gateway-wide side effect, so a GovernanceAdmin may not trigger it.
        if (!Autheris.GraphQL.Security.GraphQlCallerPrincipal.MayReloadSchema(principal))
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("FORBIDDEN")
                .SetMessage("Only cluster administrators may reload the schema.")
                .Build());
        }

        // Review E-10: schema reloads change what the gateway exposes and belong in the audit chain.
        // Write the required audit record before publishing the gateway-wide reload event (fail closed).
        var entry = new AuditLogEntry
        {
            EventType = "SCHEMA_RELOAD",
            ActorSid = principal.GetUserSid() ?? new Sid("S-1-5-21-UNKNOWN"),
            TargetTable = string.Empty,
            Decision = "ALLOW",
            TraceId = Autheris.Application.Common.TraceContextResolver.GetCurrentTraceId(),
            DetailsJson = "{}"
        };

        if (auditWriter != null)
        {
            await auditWriter.RecordRequiredAsync(entry, ct).ConfigureAwait(false);
        }
        else if (auditLog != null)
        {
            await auditLog.RecordAuditEventAsync(entry, ct).ConfigureAwait(false);
        }
        else
        {
            throw new Autheris.Application.Audit.AuditUnavailableException("The audit store is unavailable (fail-closed).");
        }

        // GQL-09: publish on the channel the catalog snapshot / GraphQL type module actually listen to ("schema:reload" had no subscriber).
        await eventBus.PublishAsync(
            Autheris.Application.Catalog.ICatalogVersionProvider.CatalogChangedEventChannel,
            new Autheris.Application.Catalog.CatalogChangedEvent(0, 0, DateTimeOffset.UtcNow),
            ct).ConfigureAwait(false);

        return true;
    }
}
