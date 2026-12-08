namespace Autheris.Application.Policy.Classification;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

public static class IngestionColumnWriterServiceCollectionExtensions
{
    /// <summary>
    /// Registers the ingestion column writer. It takes the column classification and governance domain services when they are
    /// registered; the ingestion modules resolve the writer optionally and check which writes it supports.
    /// </summary>
    public static IServiceCollection AddAutherisIngestionColumnWriter(this IServiceCollection services)
    {
        services.TryAddSingleton<IIngestionColumnWriter, IngestionColumnWriter>();
        return services;
    }
}
