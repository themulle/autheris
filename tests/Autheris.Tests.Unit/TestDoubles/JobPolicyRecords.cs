namespace Autheris.Tests.Unit.TestDoubles;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;

/// <summary>What the worker records with a completed job: the policy of every table the result was made from.</summary>
internal static class JobPolicyRecords
{
    public static async Task<IReadOnlyDictionary<string, AsyncJobTablePolicySnapshot>> OfAsync(InMemoryTableMetadataRepository tables, TableAccessDecision decision) =>
        (await tables.GetAllTablesAsync()).ToDictionary(
            static t => t.Identifier.ToString(), t => TablePolicySnapshots.Capture(t, decision), StringComparer.OrdinalIgnoreCase);
}
