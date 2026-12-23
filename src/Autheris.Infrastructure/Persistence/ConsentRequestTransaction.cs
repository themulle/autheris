namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>Inserts a consent request and runs its follow-up writes (event, audit entry) in one governance transaction.</summary>
internal static class ConsentRequestTransaction
{
    public static async Task<ConsentRequest> CreateAsync(
        IGovernanceDbSession session, ConsentRequest request, Func<DbTransaction?, ConsentRequest, Task> followUp, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(followUp);
        await using var conn = await session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var created = await ConsentSqlCore.CreateConsentRequestAsync(conn, tx, GovernanceRepository.ConsentSql.FindTableIdSql, request, ct).ConfigureAwait(false);
            await followUp(tx, created).ConfigureAwait(false);
            await session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return created;
        }
        catch
        {
            await session.RollbackTransactionAsync(tx, CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }
}
