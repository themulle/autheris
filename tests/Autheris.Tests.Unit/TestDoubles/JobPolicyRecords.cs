namespace Autheris.Tests.Unit.TestDoubles;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Products;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.DependencyInjection;

/// <summary>What the worker records with a completed job: the policy of every table the result was made from.</summary>
internal static class JobPolicyRecords
{
    public static async Task<IReadOnlyDictionary<string, AsyncJobTablePolicySnapshot>> OfAsync(InMemoryTableMetadataRepository tables, TableAccessDecision decision) =>
        (await tables.GetAllTablesAsync()).ToDictionary(
            static t => t.Identifier.ToString(), t => TablePolicySnapshots.Capture(t, decision), StringComparer.OrdinalIgnoreCase);

    /// <summary>Services that know one product, and the state of the product a decision carries.</summary>
    public static (IServiceProvider Services, string State) OfProduct(string schema, string name)
    {
        var product = new DataProduct(
            Guid.NewGuid(), schema, name, DataProductKind.View, "select 1", "h1", [], [], new Sid("S-1-5-21-1-1"), ProductCreatorAuthority.BaseOwner,
            DataProductStatus.Active, null, LoadSettings.Default, ProductLimits.Default, null);
        var products = NullFake.Create<IDataProductRepository>((m, _) =>
            m.Name == nameof(IDataProductRepository.GetProductAsync) ? Task.FromResult<DataProduct?>(product) : NullFake.UseDefault);
        return (new ServiceCollection().AddSingleton(products).BuildServiceProvider(), ProductResultBinding.Of(product));
    }
}
